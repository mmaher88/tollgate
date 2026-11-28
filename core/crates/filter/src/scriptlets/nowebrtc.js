function tollgateNoWebRTC() {
  // nowebrtc(): the page gets a peer connection that connects to nothing.
  const name = window.RTCPeerConnection ? 'RTCPeerConnection' : window.webkitRTCPeerConnection ? 'webkitRTCPeerConnection' : '';
  if (!name) return;
  const Silent = function () {};
  const nothing = function () {};
  const never = function () {
    return new Promise(() => {});
  };
  Silent.prototype = {
    close: nothing,
    createDataChannel: nothing,
    createOffer: never,
    createAnswer: never,
    setLocalDescription: never,
    setRemoteDescription: never,
    addIceCandidate: never,
    addEventListener: nothing,
    removeEventListener: nothing,
    dispatchEvent: nothing,
  };
  Silent.prototype.constructor = Silent;
  window[name] = Silent;
  if (window.RTCDataChannel) window.RTCDataChannel = nothing;
}
