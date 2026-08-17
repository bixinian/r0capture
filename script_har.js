/**
   * Initializes 'addresses' dictionary and NativeFunctions.
   */
"use strict";
var hooksInstalled = false;
rpc.exports = {
  setssllib: function (name) {
    if (hooksInstalled) {
      return;
    }
    console.log("setSSLLib => " + name);
    libname = name;
    initializeGlobals();
    return;
  },
  flushcapture: function () {
    // Pull all records that were copied before the host asked us to stop.
    // The bounded loop prevents a pathological producer from making the RPC
    // itself unbounded while still draining normal bursts completely.
    for (var i = 0; i < 128; i++) {
      if (nativeRingDrain(2048) === 0) break;
    }
    flushCaptureBatch();
    var overflow = 0;
    try {
      if (nativeRingState !== null) overflow = nativeRingState.add(12).readU32();
    } catch (error) {}
    return { "ring_overflow": overflow };
  }
};

var addresses = {};
var SSL_get_fd = null;
var SSL_get_session = null;
var SSL_SESSION_get_id = null;
var getpeername = null;
var getsockname = null;
var ntohs = null;
var ntohl = null;
var SSLstackwrite = null;
var SSLstackread = null;
var sslReadAddresses = [];
var sslWriteAddresses = [];
var metadataReadAddresses = {};
var metadataWriteAddresses = {};
var sslSessionCache = {};
var sslSessionCacheSize = 0;
var socketAddressCache = {};
var socketAddressCacheSize = 0;

var libname = "*libssl*";
var sslApiMode = "__R0CAPTURE_SSL_API__";
var processLabel = "__R0CAPTURE_PROCESS_LABEL__";
var collectStacks = "__R0CAPTURE_COLLECT_STACKS__" === "true";
var enableJavaHooks = "__R0CAPTURE_ENABLE_JAVA_HOOKS__" === "true";
var collectNativeMetadata = "__R0CAPTURE_COLLECT_NATIVE_METADATA__" === "true";
// Keep the intercepted thread's work bounded: copy each valid buffer once into
// a native slab, then let the JavaScript event loop combine many records into a
// single send(). Full slabs are sealed, not transmitted, on the hot path.
var MAX_CAPTURE_RECORD = 256 * 1024;
var MAX_CAPTURE_BATCH = 2 * 1024 * 1024;
var MAX_CAPTURE_BATCH_RECORDS = 256;
var CAPTURE_BATCH_DELAY_MS = 8;
var MAX_PENDING_CAPTURE_BATCHES = 8;
var captureBatch = [];
var captureBatchBytes = 0;
var captureBatchBuffer = null;
var pendingCaptureBatches = [];
var freeCaptureBuffers = [];
var captureBatchTimer = null;

function acquireCaptureBuffer() {
  return freeCaptureBuffers.length > 0
    ? freeCaptureBuffers.pop()
    : Memory.alloc(MAX_CAPTURE_BATCH);
}

function sealCaptureBatch() {
  if (captureBatch.length === 0 || captureBatchBuffer === null) return;
  pendingCaptureBatches.push({
    "buffer": captureBatchBuffer,
    "length": captureBatchBytes,
    "records": captureBatch
  });
  captureBatch = [];
  captureBatchBytes = 0;
  captureBatchBuffer = null;
}

function scheduleCaptureFlush() {
  if (captureBatchTimer === null) {
    captureBatchTimer = setTimeout(flushCaptureBatch, CAPTURE_BATCH_DELAY_MS);
  }
}

function flushCaptureBatch() {
  if (captureBatchTimer !== null) {
    clearTimeout(captureBatchTimer);
    captureBatchTimer = null;
  }
  sealCaptureBatch();
  if (pendingCaptureBatches.length === 0) return;
  var batches = pendingCaptureBatches;
  pendingCaptureBatches = [];
  for (var bi = 0; bi < batches.length; bi++) {
    var batch = batches[bi];
    try {
      send(
        { "r0capture_batch": true, "records": batch.records },
        batch.buffer.readByteArray(batch.length)
      );
    } catch (error) {
      console.log("[*] Capture batch flush failed: " + error);
    }
    if (freeCaptureBuffers.length < 4) freeCaptureBuffers.push(batch.buffer);
  }
}

function appendCaptureChunk(message, chunkLength, writeChunk) {
  if (captureBatchBuffer === null) captureBatchBuffer = acquireCaptureBuffer();
  if (captureBatchBytes + chunkLength > MAX_CAPTURE_BATCH ||
      captureBatch.length >= MAX_CAPTURE_BATCH_RECORDS) {
    sealCaptureBatch();
    if (pendingCaptureBatches.length >= MAX_PENDING_CAPTURE_BATCHES) {
      // This only runs when the event loop has been starved long enough to
      // retain over 16 MiB. It bounds memory instead of letting the app OOM.
      flushCaptureBatch();
    }
    captureBatchBuffer = acquireCaptureBuffer();
  }
  var batchOffset = captureBatchBytes;
  writeChunk(captureBatchBuffer.add(batchOffset), chunkLength);
  var metadata = Object.assign({}, message);
  metadata["batch_offset"] = batchOffset;
  metadata["batch_length"] = chunkLength;
  metadata["captured_at_ms"] = Date.now();
  captureBatch.push(metadata);
  captureBatchBytes += chunkLength;
  if (captureBatchBytes >= MAX_CAPTURE_BATCH ||
      captureBatch.length >= MAX_CAPTURE_BATCH_RECORDS) {
    sealCaptureBatch();
  }
  scheduleCaptureFlush();
}

function enqueueCaptured(message, buffer, length) {
  length = length | 0;
  for (var offset = 0; offset < length; offset += MAX_CAPTURE_RECORD) {
    var chunkLength = Math.min(MAX_CAPTURE_RECORD, length - offset);
    try {
      (function (source) {
        appendCaptureChunk(message, chunkLength, function (destination, size) {
          Memory.copy(destination, source, size);
        });
      })(buffer.add(offset));
    } catch (error) {
      return;
    }
  }
}

function enqueueJavaCaptured(message, byteArray, offset, length) {
  length = length | 0;
  offset = offset | 0;
  if (!byteArray || length <= 0) return;
  for (var copied = 0; copied < length; copied += MAX_CAPTURE_RECORD) {
    var chunkLength = Math.min(MAX_CAPTURE_RECORD, length - copied);
    var javaOffset = offset + copied;
    try {
      (function (sourceOffset) {
        appendCaptureChunk(message, chunkLength, function (destination, size) {
          try {
            var env = Java.vm.getEnv();
            env.getByteArrayRegion(byteArray.$h, sourceOffset, size, destination);
            env.throwIfExceptionPending();
          } catch (jniError) {
            // Compatibility fallback for older java-bridge builds.
            for (var i = 0; i < size; i++) {
              destination.add(i).writeU8(byteArray[sourceOffset + i] & 0xff);
            }
          }
        });
      })(javaOffset);
    } catch (error) {
      return;
    }
  }
}

var nativeActiveCalls = {};

// Native SSL callbacks run on the application's network threads.  Sending a
// Frida message or constructing a JavaScript object from those callbacks is
// disproportionately expensive and can stall apps that use Cronet/WebView.
// The CModule below therefore writes complete plaintext chunks into a fixed
// native ring.  A short JS timer drains that ring after the SSL routine has
// returned, preserving every byte while keeping the target thread on a small
// memcpy-only path.
var NATIVE_RING_SLOT_PAYLOAD = 64 * 1024;
// Keep enough native backlog for WebView/Cronet startup bursts.  Producers
// wait briefly for the JS drain instead of calling a JavaScript NativeCallback
// synchronously from the target's SSL thread (the old overflow path could
// stall Chromium and trigger Crashpad's renderer-gone abort).
var NATIVE_RING_SLOT_COUNT = 512;
var NATIVE_RING_HEADER_SIZE = 32;
var nativeRingSlots = null;
var nativeRingState = null;
var nativeRingLock = null;
var nativeRingPollTimer = null;
var nativeRingOverflowSeen = false;

function nativeRingSlotAddress(index) {
  return nativeRingSlots.add(index * (NATIVE_RING_HEADER_SIZE + NATIVE_RING_SLOT_PAYLOAD));
}

function nativeRingDrain(maxRecords) {
  if (nativeRingState === null || nativeRingSlots === null) return 0;
  var drained = 0;
  var head = nativeRingState.readU32();
  var tail = nativeRingState.add(4).readU32();
  while (tail !== head && drained < maxRecords) {
    var slot = nativeRingSlotAddress(tail % NATIVE_RING_SLOT_COUNT);
    // The producer publishes this sequence marker after copying the payload.
    // If a weakly ordered device exposes the head before the slot contents,
    // leave the record for the next poll instead of reading a partial body.
    if (slot.add(28).readU32() !== ((tail + 1) >>> 0)) break;
    var length = slot.readU32();
    var isRead = slot.add(20).readU32() !== 0;
    var ssl = ptr("0x" + slot.add(8).readU64().toString(16));
    if (length > 0 && length <= NATIVE_RING_SLOT_PAYLOAD) {
      try {
        var message = buildSslMessage(
          // The SSL object may already have been freed by the time the event
          // loop drains this slot.  Never dereference it here.  Its pointer is
          // still a stable per-connection identity, and all plaintext bytes
          // and HTTP headers remain complete.
          ssl, isRead, false,
          isRead ? "SSL_read" : "SSL_write",
          isRead ? SSLstackread : SSLstackwrite
        );
        enqueueCaptured(message, slot.add(NATIVE_RING_HEADER_SIZE), length);
      } catch (error) {
        // A socket can be torn down between the native return and this drain;
        // discard only the malformed record and continue with later bytes.
      }
    }
    tail++;
    nativeRingState.add(4).writeU32(tail);
    drained++;
    head = nativeRingState.readU32();
  }
  var overflow = nativeRingState.add(12).readU32();
  if (overflow !== 0 && !nativeRingOverflowSeen) {
    nativeRingOverflowSeen = true;
    console.log("[*] Native capture ring overflow; increase poll rate or ring size");
  }
  return drained;
}

function startNativeRingPoller() {
  if (nativeRingPollTimer !== null) return;
  nativeRingPollTimer = setInterval(function () {
    // Drain in bounded slices so a burst cannot starve Java hooks or Frida's
    // own event loop. The ring remains lossless under normal scheduling.
    nativeRingDrain(512);
  }, 1);
}

function enterNativeCapture(direction, ssl, threadId) {
  var key = direction + ":" + threadId + ":" + pointerKey(ssl);
  var depth = nativeActiveCalls[key] || 0;
  nativeActiveCalls[key] = depth + 1;
  return { "key": key, "capture": depth === 0 };
}

function leaveNativeCapture(state) {
  if (!state) return;
  var depth = nativeActiveCalls[state.key] || 0;
  if (depth <= 1) delete nativeActiveCalls[state.key];
  else nativeActiveCalls[state.key] = depth - 1;
}

var sslMessageCache = {};
var sslMessageCacheSize = 0;

function buildSslMessage(ssl, isRead, allowMetadata, functionName, stack) {
  var key = pointerKey(ssl) + (isRead ? ":read" : ":write") + (allowMetadata ? ":meta" : ":basic");
  var now = Date.now();
  var cached = sslMessageCache[key];
  var base;
  if (cached && now - cached.timestamp < 2000) {
    base = cached.message;
  } else {
    base = Object.assign({}, getPortsAndAddresses(
      getSafeSslFd(ssl, allowMetadata), isRead, allowMetadata
    ));
    base["ssl_session_id"] = allowMetadata
      ? getSslSessionId(ssl, true)
      : "ptr:" + pointerKey(ssl);
    base["connection_id"] = "ssl:" + pointerKey(ssl);
    base["process_id"] = Process.id;
    if (sslMessageCacheSize >= 2048) {
      sslMessageCache = {};
      sslMessageCacheSize = 0;
    }
    sslMessageCache[key] = { "timestamp": now, "message": base };
    sslMessageCacheSize++;
  }
  var message = Object.assign({}, base);
  message["function"] = functionName;
  if (stack) message["stack"] = stack;
  return message;
}

function uuid(len, radix) {
  var chars = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'.split('');
  var uuid = [], i;
  radix = radix || chars.length;

  if (len) {
    // Compact form
    for (i = 0; i < len; i++) uuid[i] = chars[0 | Math.random() * radix];
  } else {
    // rfc4122, version 4 form
    var r;

    // rfc4122 requires these characters
    uuid[8] = uuid[13] = uuid[18] = uuid[23] = '-';
    uuid[14] = '4';

    // Fill in random data. At i==19 set the high bits of clock sequence as
    // per rfc4122, sec. 4.1.5
    for (i = 0; i < 36; i++) {
      if (!uuid[i]) {
        r = 0 | Math.random() * 16;
        uuid[i] = chars[(i == 19) ? (r & 0x3) | 0x8 : r];
      }
    }
  }

  return uuid.join('');
}
function return_zero(args) {
  return 0;
}
function normalizeLibraryPattern(name) {
  if (!name || name == "*libssl*") {
    return "*libssl*";
  }
  return name.indexOf("*") == -1 ? "*" + name + "*" : name;
}
function zeroMetadata() {
  return {
    "src_port": 0,
    "src_addr": 0,
    "dst_port": 0,
    "dst_addr": 0
  };
}

function pointerKey(value) {
  try {
    return value.toString();
  } catch (error) {
    return String(value);
  }
}

function addUniqueAddress(list, seen, address) {
  var key = pointerKey(address);
  if (!seen[key]) {
    seen[key] = true;
    list.push(address);
  }
}

function initializeGlobals() {
  var resolver = new ApiResolver("module");
  var libraryPattern = normalizeLibraryPattern(libname);
  var webviewNeedles = ["sandboxed_process", "webview", "renderer"];
  var preferredNeedles = webviewNeedles.some(function (needle) {
    return processLabel.toLowerCase().indexOf(needle) !== -1;
  })
    ? ["stable_cronet", "cronet", "monochrome", "webview", "com.android.conscrypt"]
    : ["com.android.conscrypt", "stable_cronet", "cronet", "monochrome", "webview"];
  var sslPatterns = Process.platform == "darwin"
    ? ["*libboringssl*"]
    : [libraryPattern, "*boringssl*", "*conscrypt*", "*cronet*", "*monochrome*", "*webview*"];
  function collectSslMatches(name) {
    var matches = [];
    var seen = {};
    for (var pi = 0; pi < sslPatterns.length; pi++) {
      var found = [];
      try { found = resolver.enumerateMatches("exports:" + sslPatterns[pi] + "!" + name); }
      catch (error) { found = []; }
      for (var mi = 0; mi < found.length; mi++) {
        var key = pointerKey(found[mi].address);
        if (!seen[key]) { seen[key] = true; matches.push(found[mi]); }
      }
    }
    return matches;
  }
  var readFunctionName = sslApiMode === "ex" ? "SSL_read_ex" : "SSL_read";
  var writeFunctionName = sslApiMode === "ex" ? "SSL_write_ex" : "SSL_write";
  var readMatches = collectSslMatches(readFunctionName);
  var writeMatches = collectSslMatches(writeFunctionName);
  if (readMatches.length == 0 || writeMatches.length == 0) {
    throw "Could not find " + readFunctionName + "/" + writeFunctionName +
      " in configured SSL libraries";
  }
  var readSeen = {};
  var writeSeen = {};
  sslReadAddresses = [];
  sslWriteAddresses = [];
  for (var r = 0; r < readMatches.length; r++) {
    addUniqueAddress(sslReadAddresses, readSeen, readMatches[r].address);
  }
  for (var w = 0; w < writeMatches.length; w++) {
    addUniqueAddress(sslWriteAddresses, writeSeen, writeMatches[w].address);
  }
  var selectedRead = readMatches[0];
  var selectedWrite = writeMatches[0];
  for (var p = 0; p < preferredNeedles.length; p++) {
    for (var ri = 0; ri < readMatches.length; ri++) {
      if ((readMatches[ri].name || "").toLowerCase().indexOf(preferredNeedles[p]) !== -1) {
        selectedRead = readMatches[ri];
        break;
      }
    }
    for (var wi = 0; wi < writeMatches.length; wi++) {
      if ((writeMatches[wi].name || "").toLowerCase().indexOf(preferredNeedles[p]) !== -1) {
        selectedWrite = writeMatches[wi];
        break;
      }
    }
  }
  addresses[readFunctionName] = selectedRead.address;
  addresses[writeFunctionName] = selectedWrite.address;
  metadataReadAddresses = {};
  metadataWriteAddresses = {};
  metadataReadAddresses[pointerKey(selectedRead.address)] = sslApiMode !== "ex";
  var readOwner = (selectedRead.name || "").toLowerCase().split("!")[0];
  var writeOwner = (selectedWrite.name || "").toLowerCase().split("!")[0];
  if (readOwner === writeOwner) {
    metadataWriteAddresses[pointerKey(selectedWrite.address)] = sslApiMode !== "ex";
  }
  console.log("[*] Selected " + readFunctionName + " from: " + selectedRead.name);
  console.log("[*] Selected " + writeFunctionName + " from: " + selectedWrite.name);

  SSL_get_fd = return_zero;
  SSL_get_session = return_zero;
  SSL_SESSION_get_id = return_zero;
  getpeername = return_zero;
  getsockname = return_zero;
  ntohs = return_zero;
  ntohl = return_zero;
  if (collectNativeMetadata) {
    try {
      var fdMatches = collectSslMatches("SSL_get_fd");
      var sessionMatches = collectSslMatches("SSL_get_session");
      var idMatches = collectSslMatches("SSL_SESSION_get_id");
      var libcPattern = Process.platform == "darwin" ? "*libsystem*" : "*libc*";
      var peerMatches = resolver.enumerateMatches("exports:" + libcPattern + "!getpeername");
      var sockMatches = resolver.enumerateMatches("exports:" + libcPattern + "!getsockname");
      var ntohsMatches = resolver.enumerateMatches("exports:" + libcPattern + "!ntohs");
      var ntohlMatches = resolver.enumerateMatches("exports:" + libcPattern + "!ntohl");
      function ownerMatch(matches, owner) {
        if (!matches.length) return null;
        var ownerName = (owner.name || "").toLowerCase().split("!")[0];
        for (var oi = 0; oi < matches.length; oi++) {
          var candidateName = (matches[oi].name || "").toLowerCase().split("!")[0];
          if (candidateName === ownerName || (ownerName && candidateName.indexOf(ownerName) !== -1)) {
            return matches[oi];
          }
        }
        return matches[0];
      }
      if (fdMatches.length) {
        var fdMatch = ownerMatch(fdMatches, selectedRead);
        SSL_get_fd = new NativeFunction(fdMatch.address, "int", ["pointer"]);
      }
      if (sessionMatches.length) {
        SSL_get_session = new NativeFunction(ownerMatch(sessionMatches, selectedRead).address, "pointer", ["pointer"]);
      }
      if (idMatches.length) {
        SSL_SESSION_get_id = new NativeFunction(ownerMatch(idMatches, selectedRead).address, "pointer", ["pointer", "pointer"]);
      }
      if (peerMatches.length) getpeername = new NativeFunction(peerMatches[0].address, "int", ["int", "pointer", "pointer"]);
      if (sockMatches.length) getsockname = new NativeFunction(sockMatches[0].address, "int", ["int", "pointer", "pointer"]);
      if (ntohsMatches.length) ntohs = new NativeFunction(ntohsMatches[0].address, "uint16", ["uint16"]);
      if (ntohlMatches.length) ntohl = new NativeFunction(ntohlMatches[0].address, "uint32", ["uint32"]);
    } catch (error) {
      console.log("[*] Native metadata unavailable: " + error);
    }
  }
}
initializeGlobals();

function ipToNumber(ip) {
  var num = 0;
  if (ip == "") {
    return num;
  }
  var aNum = ip.split(".");
  if (aNum.length != 4) {
    return num;
  }
  num += parseInt(aNum[0]) << 0;
  num += parseInt(aNum[1]) << 8;
  num += parseInt(aNum[2]) << 16;
  num += parseInt(aNum[3]) << 24;
  num = num >>> 0;//这个很关键，不然可能会出现负数的情况
  return num;
}

/**
 * Returns a dictionary of a sockfd's "src_addr", "src_port", "dst_addr", and
 * "dst_port".
 * @param {int} sockfd The file descriptor of the socket to inspect.
 * @param {boolean} isRead If true, the context is an SSL_read call. If
 *     false, the context is an SSL_write call.
 * @return {dict} Dictionary of sockfd's "src_addr", "src_port", "dst_addr",
 *     and "dst_port".
 */
function getPortsAndAddresses(sockfd, isRead, allowMetadata) {
  if (!collectNativeMetadata || !allowMetadata || !sockfd) {
    return zeroMetadata();
  }
  var cacheKey = String(sockfd) + (isRead ? ":read" : ":write");
  var cached = socketAddressCache[cacheKey];
  var now = Date.now();
  if (cached && now - cached.timestamp < 1000) {
    return cached.message;
  }
  var message = {};
  var src_dst = ["src", "dst"];
  for (var i = 0; i < src_dst.length; i++) {
    var sockAddr = null;
    try {
      if ((src_dst[i] == "src") ^ isRead) {
        sockAddr = Socket.localAddress(sockfd)
      }
      else {
        sockAddr = Socket.peerAddress(sockfd)
      }
    } catch (error) {
      sockAddr = null;
    }
    if (sockAddr == null) {
      // 网络超时or其他原因可能导致socket被关闭
      message[src_dst[i] + "_port"] = 0
      message[src_dst[i] + "_addr"] = 0
    } else {
      message[src_dst[i] + "_port"] = (sockAddr.port & 0xFFFF)
      message[src_dst[i] + "_addr"] = ntohl(ipToNumber(sockAddr.ip.split(":").pop()))
    }
  }
  if (socketAddressCacheSize >= 256) {
    socketAddressCache = {};
    socketAddressCacheSize = 0;
  }
  socketAddressCache[cacheKey] = { timestamp: now, message: message };
  socketAddressCacheSize++;
  return message;
}
/**
 * Get the session_id of SSL object and return it as a hex string.
 * @param {!NativePointer} ssl A pointer to an SSL object.
 * @return {dict} A string representing the session_id of the SSL object's
 *     SSL_SESSION. For example,
 *     "59FD71B7B90202F359D89E66AE4E61247954E28431F6C6AC46625D472FF76336".
 */
function getSslSessionId(ssl, allowMetadata) {
  if (!collectNativeMetadata || !allowMetadata) {
    return 0;
  }
  var cacheKey = ssl.toString();
  if (sslSessionCache[cacheKey] !== undefined) {
    return sslSessionCache[cacheKey];
  }
  try {
    var session = SSL_get_session(ssl);
    if (session == 0) {
      return 0;
    }
    var len = Memory.alloc(4);
    var p = SSL_SESSION_get_id(session, len);
    len = len.readU32();
    var session_id = "";
    for (var i = 0; i < len; i++) {
      // Read a byte, convert it to a hex string (0xAB ==> "AB"), and append
      // it to session_id.
      session_id +=
        ("0" + p.add(i).readU8().toString(16).toUpperCase()).slice(-2);
    }
    if (sslSessionCacheSize >= 1024) {
      sslSessionCache = {};
      sslSessionCacheSize = 0;
    }
    sslSessionCache[cacheKey] = session_id;
    sslSessionCacheSize++;
    return session_id;
  } catch (error) {
    return 0;
  }
}

function getSafeSslFd(ssl, allowMetadata) {
  if (!collectNativeMetadata || !allowMetadata) {
    return 0;
  }
  try {
    return SSL_get_fd(ssl);
  } catch (error) {
    return 0;
  }
}

var nativeHotModule = null;
var nativeHotMetaData = null;
var nativeHotNoMetaData = null;

function initializeNativeHotCallbacks() {
  if (nativeHotModule !== null) return;
  try {
    nativeRingState = Memory.alloc(16);
    nativeRingState.writeU32(0);       // head
    nativeRingState.add(4).writeU32(0); // tail
    nativeRingState.add(8).writeU32(0); // producer lock
    nativeRingState.add(12).writeU32(0); // overflow counter
    nativeRingLock = Memory.alloc(8);
    nativeRingLock.writeU64(0);
    nativeRingSlots = Memory.alloc(
      NATIVE_RING_SLOT_COUNT * (NATIVE_RING_HEADER_SIZE + NATIVE_RING_SLOT_PAYLOAD)
    );
    nativeHotModule = new CModule(`
#include <gum/guminterceptor.h>
#include <gum/gumspinlock.h>
#include <stdint.h>
#include <string.h>

#define R0_SLOT_PAYLOAD 65536
#define R0_SLOT_COUNT 512
#define R0_SLOT_HEADER 32

typedef struct {
  void * ssl;
  void * buffer;
  int requested;
} R0CaptureState;

static void
save_state(GumInvocationContext * ic)
{
  R0CaptureState * state = (R0CaptureState *)
      gum_invocation_context_get_listener_invocation_data(ic, sizeof(R0CaptureState));
  if (state == NULL) return;
  state->ssl = gum_invocation_context_get_nth_argument(ic, 0);
  state->buffer = gum_invocation_context_get_nth_argument(ic, 1);
  state->requested = (int) (intptr_t) gum_invocation_context_get_nth_argument(ic, 2);
}

extern uint8_t r0_ring_slots[];
extern volatile uint32_t r0_ring_state[];
extern GumSpinlock r0_ring_lock;

typedef struct __attribute__((packed)) {
  uint32_t length;
  uint32_t offset;
  uint64_t ssl;
  uint32_t requested;
  uint32_t is_read;
  uint32_t allow_metadata;
  uint32_t reserved;
  uint8_t data[R0_SLOT_PAYLOAD];
} R0RingSlot;

static void
push_capture(GumInvocationContext * ic, R0CaptureState * state,
    int result, int is_read)
{
  if (state == NULL || state->ssl == NULL || state->buffer == NULL) return;
  if (result <= 0) return;
  int length = is_read ? result : result < state->requested ? result : state->requested;
  if (length <= 0) return;
  volatile uint32_t * counters = r0_ring_state;
  R0RingSlot * slots = (R0RingSlot *) r0_ring_slots;
  gpointer data = gum_invocation_context_get_listener_function_data(ic);
  uint32_t allow_metadata = (data != NULL && *((int *) data) != 0) ? 1 : 0;
  int copied = 0;
  while (copied < length) {
    int chunk = length - copied;
    if (chunk > R0_SLOT_PAYLOAD) chunk = R0_SLOT_PAYLOAD;
    int stored = 0;
    // The consumer normally frees a slot within a few microseconds.  Waiting
    // here keeps the overflow path native and bounded; importantly, it never
    // enters the Frida JavaScript VM from an app network thread.  If the host
    // is genuinely unable to keep up, count the drop and return rather than
    // blocking the target indefinitely.
    for (volatile uint32_t attempt = 0; attempt < 20000; attempt++) {
      gum_spinlock_acquire(&r0_ring_lock);
      uint32_t head = counters[0];
      uint32_t tail = counters[1];
      if ((uint32_t) (head - tail) < R0_SLOT_COUNT) {
        R0RingSlot * slot = &slots[head % R0_SLOT_COUNT];
        memcpy(slot->data, ((uint8_t *) state->buffer) + copied, (size_t) chunk);
        slot->length = (uint32_t) chunk;
        slot->offset = (uint32_t) copied;
        slot->ssl = (uint64_t) (uintptr_t) state->ssl;
        slot->requested = (uint32_t) state->requested;
        slot->is_read = is_read ? 1 : 0;
        slot->allow_metadata = allow_metadata;
        // Publish the slot only after every header field and payload byte is set.
        slot->reserved = head + 1;
        counters[0] = head + 1;
        stored = 1;
        gum_spinlock_release(&r0_ring_lock);
        break;
      }
      gum_spinlock_release(&r0_ring_lock);
    }
    if (!stored) {
      counters[3]++;
      return;
    }
    copied += chunk;
  }
}

static void
emit_result(GumInvocationContext * ic, int is_read)
{
  R0CaptureState * state = (R0CaptureState *)
      gum_invocation_context_get_listener_invocation_data(ic, sizeof(R0CaptureState));
  if (state == NULL || state->ssl == NULL || state->buffer == NULL) return;
  if (gum_invocation_context_get_depth(ic) > 1) return;
  push_capture(ic, state,
      (int) (intptr_t) gum_invocation_context_get_return_value(ic), is_read);
}

void onEnterRead(GumInvocationContext * ic) { save_state(ic); }
void onLeaveRead(GumInvocationContext * ic) { emit_result(ic, 1); }
void onEnterWrite(GumInvocationContext * ic) { save_state(ic); }
void onLeaveWrite(GumInvocationContext * ic) { emit_result(ic, 0); }
`, {
      r0_ring_slots: nativeRingSlots,
      r0_ring_state: nativeRingState,
      r0_ring_lock: nativeRingLock,
    });
    nativeHotMetaData = Memory.alloc(4);
    nativeHotMetaData.writeS32(1);
    nativeHotNoMetaData = Memory.alloc(4);
    nativeHotNoMetaData.writeS32(0);
    startNativeRingPoller();
    console.log("[*] Native hot-path CModule ring enabled");
  } catch (error) {
    nativeHotModule = null;
    nativeRingSlots = null;
    nativeRingState = null;
    nativeRingLock = null;
    console.log("[*] CModule native ring unavailable; using JS callbacks: " + error);
  }
}

initializeNativeHotCallbacks();

function attachSslRead(address, allowMetadata) {
  try {
    if (nativeHotModule !== null) {
      Interceptor.attach(
        address,
        { onEnter: nativeHotModule.onEnterRead, onLeave: nativeHotModule.onLeaveRead },
        allowMetadata ? nativeHotMetaData : nativeHotNoMetaData
      );
      return;
    }
    Interceptor.attach(address, {
      onEnter: function (args) {
        this.ssl = args[0];
        this.buf = args[1];
        this.captureState = enterNativeCapture("read", this.ssl, this.threadId);
      },
      onLeave: function (retval) {
        try {
          retval |= 0;
          if (retval > 0 && this.captureState && this.captureState.capture) {
            var message = buildSslMessage(
              this.ssl, true, allowMetadata, "SSL_read", SSLstackread
            );
            enqueueCaptured(message, this.buf, retval);
          }
        } finally {
          leaveNativeCapture(this.captureState);
        }
      }
    });
  } catch (error) { console.log("[*] SSL_read hook skipped: " + error); }
}

function attachSslWrite(address, allowMetadata) {
  try {
    if (nativeHotModule !== null) {
      Interceptor.attach(
        address,
        { onEnter: nativeHotModule.onEnterWrite, onLeave: nativeHotModule.onLeaveWrite },
        allowMetadata ? nativeHotMetaData : nativeHotNoMetaData
      );
      return;
    }
    Interceptor.attach(address, {
      onEnter: function (args) {
        this.ssl = args[0];
        this.buf = args[1];
        this.length = parseInt(args[2]);
        this.captureState = enterNativeCapture("write", this.ssl, this.threadId);
      },
      onLeave: function (retval) {
        try {
          retval |= 0;
          if (retval > 0 && this.captureState && this.captureState.capture) {
            var message = buildSslMessage(
              this.ssl, false, allowMetadata, "SSL_write", SSLstackwrite
            );
            enqueueCaptured(message, this.buf, Math.min(retval, this.length));
          }
        } finally {
          leaveNativeCapture(this.captureState);
        }
      }
    });
  } catch (error) { console.log("[*] SSL_write hook skipped: " + error); }
}

function readSizeT(pointer) {
  if (pointer === null || pointer.isNull()) return 0;
  try {
    return Process.pointerSize === 8 ? pointer.readU64().toNumber() : pointer.readU32();
  } catch (error) {
    return 0;
  }
}

function attachSslEx(address, isRead) {
  var functionName = isRead ? "SSL_read_ex" : "SSL_write_ex";
  try {
    Interceptor.attach(address, {
      onEnter: function (args) {
        this.ssl = args[0];
        this.buf = args[1];
        this.requested = Process.pointerSize === 8
          ? parseInt(args[2].toString(), 16)
          : args[2].toUInt32();
        this.actual = args[3];
        this.captureState = enterNativeCapture(
          isRead ? "read" : "write", this.ssl, this.threadId
        );
      },
      onLeave: function (retval) {
        try {
          var actual = readSizeT(this.actual);
          if (retval.toInt32() > 0 && actual > 0 &&
              this.captureState && this.captureState.capture) {
            enqueueCaptured(
              buildSslMessage(this.ssl, isRead, false, functionName, ""),
              this.buf, Math.min(actual, this.requested)
            );
          }
        } finally {
          leaveNativeCapture(this.captureState);
        }
      }
    });
  } catch (error) {
    console.log("[*] " + functionName + " hook skipped: " + error);
  }
}

for (var readIndex = 0; readIndex < sslReadAddresses.length; readIndex++) {
  var readAddress = sslReadAddresses[readIndex];
  if (sslApiMode === "ex") attachSslEx(readAddress, true);
  else attachSslRead(readAddress, !!metadataReadAddresses[pointerKey(readAddress)]);
}
for (var writeIndex = 0; writeIndex < sslWriteAddresses.length; writeIndex++) {
  var writeAddress = sslWriteAddresses[writeIndex];
  if (sslApiMode === "ex") attachSslEx(writeAddress, false);
  else attachSslWrite(writeAddress, !!metadataWriteAddresses[pointerKey(writeAddress)]);
}
hooksInstalled = true;

function safeJavaSend(message) {
  try { send(message); } catch (error) { console.log("[*] Java telemetry send failed: " + error); }
}

if ((enableJavaHooks || collectStacks) && typeof Java !== 'undefined' && Java.available) {
  // Install Java method replacements after the process has completed its
  // first scheduling/binder turn. Native SSL hooks are already active, while
  // this short deferral prevents class resolution and overload replacement
  // from blocking a foreground WebView during attach.
  setTimeout(function () {
    Java.perform(function () {
    var JavaLog = null;
    var JavaThrowable = null;
    try {
      JavaLog = Java.use("android.util.Log");
      JavaThrowable = Java.use("java.lang.Throwable");
    } catch (error) {
      console.log("[*] Java stack helpers unavailable: " + error);
    }
    function stackTrace() {
      if (!collectStacks || JavaLog === null || JavaThrowable === null) return "";
      try { return JavaLog.getStackTraceString(JavaThrowable.$new()).toString(); } catch (error) { return ""; }
    }
    function installJavaHook(label, installer) {
      try { installer(); console.log("[*] Java hook installed: " + label); }
      catch (error) { console.log("[*] Java hook skipped: " + label + " (" + error + ")"); }
    }
    function endpointParts(address) {
      var result = { ip: "", port: 0 };
      try {
        var text = address.toString();
        var match = text.match(/(?:^|\/)(?:\[([^\]]+)\]|([^:]+)):(\d+)$/);
        if (match) { result.ip = match[1] || match[2] || ""; result.port = parseInt(match[3]) || 0; }
      } catch (error) {}
      return result;
    }
    var javaSocketCache = {};
    var javaSocketCacheSize = 0;
    function socketMessage(stream, isRead, fd) {
      var cacheKey = (fd ? fd.toString() : "unknown") + (isRead ? ":read" : ":write");
      var now = Date.now();
      var cached = javaSocketCache[cacheKey];
      var base;
      if (cached && now - cached.timestamp < 2000) {
        base = cached.message;
      } else {
        // Do not call Socket.getLocalSocketAddress()/getRemoteSocketAddress()
        // or hashCode() on the app's I/O thread.  Those Java calls can enter
        // framework locks and were the main source of WebView/OkHttp stalls.
        // The native SSL path supplies endpoint metadata asynchronously; the
        // Java path keeps its fd/connection identity and all plaintext bytes.
        base = zeroMetadata();
        base["process_id"] = Process.id;
        base["ssl_session_id"] = "";
        base["connection_id"] = "socket:fd:" + (fd ? fd.toString() : "unknown");
        if (javaSocketCacheSize >= 1024) {
          javaSocketCache = {};
          javaSocketCacheSize = 0;
        }
        javaSocketCache[cacheKey] = { timestamp: now, message: base };
        javaSocketCacheSize++;
      }
      var message = Object.assign({}, base);
      var stack = stackTrace();
      if (stack) message["stack"] = stack;
      return message;
    }
    if (enableJavaHooks) {
      installJavaHook("java.net.SocketOutputStream.socketWrite0", function () {
        var Output = Java.use("java.net.SocketOutputStream");
        var original = Output.socketWrite0.overload("java.io.FileDescriptor", "[B", "int", "int");
        original.implementation = function (fd, bytes, offset, count) {
          var result = original.call(this, fd, bytes, offset, count);
          try {
            if (count > 0) {
              var message = socketMessage(this, false, fd); message["function"] = "HTTP_send";
              enqueueJavaCaptured(message, bytes, offset, count);
            }
          } catch (error) { console.log("[*] SocketOutputStream capture skipped: " + error); }
          return result;
        };
      });
      installJavaHook("java.net.SocketInputStream.socketRead0", function () {
        var Input = Java.use("java.net.SocketInputStream");
        var original = Input.socketRead0.overload("java.io.FileDescriptor", "[B", "int", "int", "int");
        original.implementation = function (fd, bytes, offset, count, timeout) {
          var result = original.call(this, fd, bytes, offset, count, timeout);
          try {
            if (result > 0) {
              var message = socketMessage(this, true, fd); message["function"] = "HTTP_recv";
              enqueueJavaCaptured(message, bytes, offset, result);
            }
          } catch (error) { console.log("[*] SocketInputStream capture skipped: " + error); }
          return result;
        };
      });
      // Keep the client-certificate access points observable without doing
      // file I/O or exporting private key material from the target process.
      // The one-shot marker preserves the hook while keeping repeated TLS
      // handshakes off the hot path.
      installJavaHook("KeyStore.PrivateKeyEntry access locator", function () {
        var Entry = Java.use("java.security.KeyStore$PrivateKeyEntry");
        var originalPrivateKey = Entry.getPrivateKey.overload();
        var originalChain = Entry.getCertificateChain.overload();
        var seen = {};
        function notice(kind, entry) {
          try {
            var key = kind + ":" + (entry.$h ? entry.$h.toString() : entry.toString());
            if (seen[key]) return;
            seen[key] = true;
            safeJavaSend({
              "function": "KeyStore." + kind + " accessed",
              "process_id": Process.id,
              "stack": stackTrace()
            });
          } catch (error) {}
        }
        originalPrivateKey.implementation = function () {
          var result = originalPrivateKey.call(this);
          notice("getPrivateKey", this);
          return result;
        };
        originalChain.implementation = function () {
          var result = originalChain.call(this);
          notice("getCertificateChain", this);
          return result;
        };
      });
    }
    installJavaHook("java.io.File pinning locator", function () {
      var File = Java.use("java.io.File");
      var original = File.$init.overload("java.io.File", "java.lang.String");
      original.implementation = function (file, cert) {
        var result = original.call(this, file, cert);
        try {
          var path = file.getPath().toString(); var stack = stackTrace();
          if (path.indexOf("cacert") >= 0 && stack.indexOf("X509TrustManagerExtensions.checkServerTrusted") >= 0) {
            safeJavaSend({"function": "SSLpinning position locator => " + path + " " + cert, "process_id": Process.id, "stack": stack});
          }
        } catch (error) {}
        return result;
      };
    });
    if (collectStacks) {
      installJavaHook("Conscrypt SSL stack locator", function () {
        var Out = Java.use("com.android.org.conscrypt.ConscryptFileDescriptorSocket$SSLOutputStream");
        var In = Java.use("com.android.org.conscrypt.ConscryptFileDescriptorSocket$SSLInputStream");
        var outOriginal = Out.write.overload("[B", "int", "int");
        var inOriginal = In.read.overload("[B", "int", "int");
        outOriginal.implementation = function (bytes, offset, count) { var result = outOriginal.call(this, bytes, offset, count); SSLstackwrite = stackTrace(); return result; };
        inOriginal.implementation = function (bytes, offset, count) { var result = inOriginal.call(this, bytes, offset, count); SSLstackread = stackTrace(); return result; };
      });
      installJavaHook("Legacy Conscrypt SSL stack locator", function () {
        var Out = Java.use("com.android.org.conscrypt.OpenSSLSocketImpl$SSLOutputStream");
        var In = Java.use("com.android.org.conscrypt.OpenSSLSocketImpl$SSLInputStream");
        var outOriginal = Out.write.overload("[B", "int", "int");
        var inOriginal = In.read.overload("[B", "int", "int");
        outOriginal.implementation = function (bytes, offset, count) { var result = outOriginal.call(this, bytes, offset, count); SSLstackwrite = stackTrace(); return result; };
        inOriginal.implementation = function (bytes, offset, count) { var result = inOriginal.call(this, bytes, offset, count); SSLstackread = stackTrace(); return result; };
      });
    }
    });
  }, 350);
}
