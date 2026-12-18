#include <jni.h>

#include <libusb.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <signal.h>
#include <string>
#include <sys/types.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "IRadio.h"
#include "RxPacket.h"
#include "SelectedChannel.h"
#include "UsbOpen.h"
#include "WiFiDriver.h"
#include "ieee80211_radiotap.h"
#include "logger.h"

namespace {

struct Session {
  jlong id = 0;
  std::shared_ptr<Logger> logger;
  libusb_context *context = nullptr;
  libusb_device_handle *handle = nullptr;
  std::shared_ptr<devourer::UsbDeviceLock> lock;
  int usbFd = -1;
  int iface = -1;
  std::unique_ptr<IRadio> radio;
  std::thread rxThread;
  std::atomic<bool> running{false};
  int outputFd = -1;
  pid_t childPid = -1;
  uint8_t channel = 6;
  uint8_t width = 0;
  std::mutex writeMutex;
};

std::mutex gSessionsMutex;
std::map<jlong, std::unique_ptr<Session>> gSessions;
jlong gNextId = 1;

void throwRuntime(JNIEnv *env, const std::string &message) {
  jclass type = env->FindClass("java/lang/RuntimeException");
  if (type != nullptr) {
    env->ThrowNew(type, message.c_str());
    env->DeleteLocalRef(type);
  }
}

std::string jstringToStd(JNIEnv *env, jstring value) {
  if (value == nullptr) return {};
  const char *chars = env->GetStringUTFChars(value, nullptr);
  if (chars == nullptr) return {};
  std::string result(chars);
  env->ReleaseStringUTFChars(value, chars);
  return result;
}

void write16(uint8_t *dst, uint16_t value) {
  dst[0] = static_cast<uint8_t>(value);
  dst[1] = static_cast<uint8_t>(value >> 8);
}

void write32(uint8_t *dst, uint32_t value) {
  dst[0] = static_cast<uint8_t>(value);
  dst[1] = static_cast<uint8_t>(value >> 8);
  dst[2] = static_cast<uint8_t>(value >> 16);
  dst[3] = static_cast<uint8_t>(value >> 24);
}

void write64(uint8_t *dst, uint64_t value) {
  write32(dst, static_cast<uint32_t>(value));
  write32(dst + 4, static_cast<uint32_t>(value >> 32));
}

bool writeAll(int fd, const uint8_t *data, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    ssize_t written = ::write(fd, data + offset, length - offset);
    if (written > 0) {
      offset += static_cast<size_t>(written);
      continue;
    }
    if (written < 0 && errno == EINTR) continue;
    return false;
  }
  return true;
}

uint16_t channelFrequency(uint8_t channel) {
  if (channel >= 1 && channel <= 13) return static_cast<uint16_t>(2407 + channel * 5);
  if (channel == 14) return 2484;
  if (channel >= 36 && channel <= 196) return static_cast<uint16_t>(5000 + channel * 5);
  return 0;
}

bool writePcapHeader(int fd) {
  uint8_t header[24] = {0};
  write32(header, 0xa1b2c3d4);
  write16(header + 4, 2);
  write16(header + 6, 4);
  write32(header + 16, 65535);
  write32(header + 20, 105);
  return writeAll(fd, header, sizeof(header));
}

void writeFrame(Session *session, const Packet &packet) {
  if (packet.RxAtrib.pkt_rpt_type != RX_PACKET_TYPE::NORMAL_RX) return;
  if (session->outputFd < 0 || packet.Data.empty()) return;

  constexpr size_t radiotapLength = 23;
  size_t frameLength = std::min<size_t>(packet.Data.size(), 65535 - radiotapLength);
  std::vector<uint8_t> buffer(16 + radiotapLength + frameLength, 0);

  timeval now{};
  gettimeofday(&now, nullptr);
  write32(buffer.data(), static_cast<uint32_t>(now.tv_sec));
  write32(buffer.data() + 4, static_cast<uint32_t>(now.tv_usec));
  write32(buffer.data() + 8, static_cast<uint32_t>(buffer.size()));
  write32(buffer.data() + 12, static_cast<uint32_t>(buffer.size()));

  uint8_t *radiotap = buffer.data() + 16;
  write16(radiotap + 2, radiotapLength);
  write32(radiotap + 4, (1u << IEEE80211_RADIOTAP_TSFT)
                            | (1u << IEEE80211_RADIOTAP_FLAGS)
                            | (1u << IEEE80211_RADIOTAP_RATE)
                            | (1u << IEEE80211_RADIOTAP_CHANNEL)
                            | (1u << IEEE80211_RADIOTAP_DBM_ANTSIGNAL));
  write64(radiotap + 8, packet.RxAtrib.tsfl);
  radiotap[16] = static_cast<uint8_t>(
      (packet.RxAtrib.fcs_present ? IEEE80211_RADIOTAP_F_FCS : 0)
      | (packet.RxAtrib.crc_err ? IEEE80211_RADIOTAP_F_BADFCS : 0));
  radiotap[17] = 0xff;
  write16(radiotap + 18, channelFrequency(session->channel));
  write16(radiotap + 20, 0);
  uint8_t rssi = packet.RxAtrib.rssi[0];
  radiotap[22] = static_cast<uint8_t>(-static_cast<int16_t>(std::min<uint8_t>(rssi, 127)));

  std::memcpy(radiotap + radiotapLength, packet.Data.data(), frameLength);

  std::lock_guard<std::mutex> guard(session->writeMutex);
  writeAll(session->outputFd, buffer.data(), buffer.size());
}

void rxWorker(Session *session) {
  SelectedChannel selected{};
  selected.Channel = session->channel;
  selected.ChannelOffset = 0;
  selected.ChannelWidth = static_cast<ChannelWidth_t>(session->width);
  try {
    session->radio->StartRxLoop([session](const Packet &packet) {
      try {
        writeFrame(session, packet);
      } catch (...) {
      }
    });
  } catch (...) {
  }
  session->running.store(false);
}

void waitForChild(Session *session) {
  if (session->childPid <= 0) return;
  for (int i = 0; i < 40; ++i) {
    int status = 0;
    pid_t result = ::waitpid(session->childPid, &status, WNOHANG);
    if (result == session->childPid || result < 0) break;
    usleep(50000);
  }
  int status = 0;
  pid_t result = ::waitpid(session->childPid, &status, WNOHANG);
  if (result == 0) {
    ::kill(session->childPid, SIGTERM);
    ::waitpid(session->childPid, &status, 0);
  }
  session->childPid = -1;
}

void stopSession(Session *session) {
  if (session->radio && session->running.load()) {
    session->radio->StopRxLoop();
    if (session->rxThread.joinable()) session->rxThread.join();
    session->running.store(false);
  } else if (session->rxThread.joinable()) {
    session->rxThread.join();
  }

  if (session->outputFd >= 0) {
    ::close(session->outputFd);
    session->outputFd = -1;
  }
  waitForChild(session);
}

void destroySession(Session *session) {
  stopSession(session);
  session->radio.reset();
  if (session->handle != nullptr && session->iface >= 0) {
    libusb_release_interface(session->handle, session->iface);
  }
  if (session->handle != nullptr) {
    libusb_close(session->handle);
    session->handle = nullptr;
  }
  if (session->context != nullptr) {
    libusb_exit(session->context);
    session->context = nullptr;
  }
  if (session->usbFd >= 0) {
    ::close(session->usbFd);
    session->usbFd = -1;
  }
  session->lock.reset();
}

Session *findSession(JNIEnv *env, jlong id) {
  std::lock_guard<std::mutex> guard(gSessionsMutex);
  auto it = gSessions.find(id);
  if (it == gSessions.end()) {
    throwRuntime(env, "Unknown wlanusb session");
    return nullptr;
  }
  return it->second.get();
}

} // namespace

extern "C" JNIEXPORT jlong JNICALL
Java_com_wlanrelay_usb_UsbWifiBridge_nativeOpen(JNIEnv *env, jclass, jint fd,
                                                jstring lockDir) {
  static std::once_flag sigpipeOnce;
  std::call_once(sigpipeOnce, [] { signal(SIGPIPE, SIG_IGN); });

  auto session = std::make_unique<Session>();
  session->logger = std::make_shared<Logger>();
  session->logger->set_level(Logger::Level::Warn);

  libusb_set_option(nullptr, LIBUSB_OPTION_NO_DEVICE_DISCOVERY);
  int result = libusb_init(&session->context);
  if (result != LIBUSB_SUCCESS) {
    throwRuntime(env, std::string("libusb_init failed: ") + libusb_strerror(result));
    return 0;
  }

  session->usbFd = ::dup(fd);
  if (session->usbFd < 0) {
    destroySession(session.get());
    throwRuntime(env, "dup(UsbDeviceConnection fd) failed");
    return 0;
  }

  result = libusb_wrap_sys_device(
      session->context, static_cast<intptr_t>(session->usbFd), &session->handle);
  if (result != LIBUSB_SUCCESS || session->handle == nullptr) {
    destroySession(session.get());
    throwRuntime(env, std::string("libusb_wrap_sys_device failed: ") + libusb_strerror(result));
    return 0;
  }

  session->iface = devourer::find_wifi_interface(session->handle);
  if (session->iface < 0) session->iface = 0;

  std::string lockPath = jstringToStd(env, lockDir);
  if (lockPath.empty()) lockPath = "/data/local/tmp";
  std::shared_ptr<devourer::UsbDeviceLock> lock;
  result = devourer::claim_interface_then_reset(
      session->handle, session->iface, session->logger, false, lock, lockPath,
      session->context);
  if (result != LIBUSB_SUCCESS) {
    destroySession(session.get());
    throwRuntime(env, std::string("claim_interface failed: ") + libusb_strerror(result));
    return 0;
  }
  session->lock = std::move(lock);

  WiFiDriver driver(session->logger);
  session->radio = driver.CreateRadio(session->handle, session->context, session->lock);
  if (!session->radio) {
    destroySession(session.get());
    throwRuntime(env, "Unsupported USB Wi-Fi adapter");
    return 0;
  }

  jlong id = gNextId++;
  session->id = id;
  {
    std::lock_guard<std::mutex> guard(gSessionsMutex);
    gSessions[id] = std::move(session);
  }
  return id;
}

extern "C" JNIEXPORT void JNICALL
Java_com_wlanrelay_usb_UsbWifiBridge_nativeStartCapture(
    JNIEnv *env, jclass, jlong id, jstring binaryPath, jobjectArray arguments,
    jint channel, jint width) {
  Session *session = findSession(env, id);
  if (session == nullptr) return;
  if (session->running.load()) {
    throwRuntime(env, "Capture already running");
    return;
  }

  std::string executable = jstringToStd(env, binaryPath);
  if (executable.empty()) {
    throwRuntime(env, "Empty airodump-ng path");
    return;
  }

  std::vector<std::string> argumentValues{executable};
  if (arguments != nullptr) {
    jsize count = env->GetArrayLength(arguments);
    for (jsize i = 0; i < count; ++i) {
      auto value = static_cast<jstring>(env->GetObjectArrayElement(arguments, i));
      argumentValues.push_back(jstringToStd(env, value));
      env->DeleteLocalRef(value);
    }
  }

  session->channel = static_cast<uint8_t>(channel);
  session->width = static_cast<uint8_t>(width);

  SelectedChannel selected{};
  selected.Channel = session->channel;
  selected.ChannelOffset = 0;
  selected.ChannelWidth = static_cast<ChannelWidth_t>(session->width);
  session->radio->InitWrite(selected);

  int pipeFds[2] = {-1, -1};
  if (::pipe2(pipeFds, O_CLOEXEC) != 0) {
    throwRuntime(env, "pipe2 failed");
    return;
  }

  std::vector<char *> argv;
  argv.reserve(argumentValues.size() + 1);
  for (auto &value : argumentValues) argv.push_back(value.data());
  argv.push_back(nullptr);

  pid_t child = ::fork();
  if (child < 0) {
    ::close(pipeFds[0]);
    ::close(pipeFds[1]);
    throwRuntime(env, "fork failed");
    return;
  }
  if (child == 0) {
    ::close(pipeFds[1]);
    ::dup2(pipeFds[0], STDIN_FILENO);
    ::close(pipeFds[0]);
    if (session->usbFd >= 0) ::close(session->usbFd);
    ::execv(executable.c_str(), argv.data());
    _exit(127);
  }

  ::close(pipeFds[0]);
  session->outputFd = pipeFds[1];
  session->childPid = child;
  if (!writePcapHeader(session->outputFd)) {
    stopSession(session);
    throwRuntime(env, "Failed to write pcap header to airodump-ng");
    return;
  }

  session->running.store(true);
  session->rxThread = std::thread(rxWorker, session);
}

extern "C" JNIEXPORT void JNICALL
Java_com_wlanrelay_usb_UsbWifiBridge_nativeStopCapture(JNIEnv *env, jclass,
                                                      jlong id) {
  Session *session = findSession(env, id);
  if (session != nullptr) stopSession(session);
}

extern "C" JNIEXPORT void JNICALL
Java_com_wlanrelay_usb_UsbWifiBridge_nativeClose(JNIEnv *env, jclass, jlong id) {
  Session *session = findSession(env, id);
  if (session == nullptr) return;
  destroySession(session);
  std::lock_guard<std::mutex> guard(gSessionsMutex);
  gSessions.erase(id);
}
