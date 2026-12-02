// Keeps the videos of a page from starting by themselves. The proxy puts it at the head
// of scriptlets.js when the setting asks for it (see cosmetic.rs), so it runs before any
// of the page's own scripts, in the page and in each of its frames.
//
// The rule is the one iOS had for every video until iOS 10, and still has in Low Power
// Mode: a video starts when the visitor asks for it.
//
// - Asking is a tap, a click or a key, and a play that follows within a few seconds:
//   players fetch before they play. Moving a finger over the page to scroll is not.
// - A video the visitor has started may start again by itself: after a pause for
//   buffering, after an advertisement, with the next part of a list.
// - A silent clip that loops is a picture that moves, what GIFs became, and plays.
// - A camera or a call (a MediaStream) is not a video that plays by itself.
//
// A play() that is refused fails as the browser's own refusal does, with NotAllowedError,
// which pages are written to cope with.
(function () {
  'use strict';
  const Media = window.HTMLMediaElement;
  const Video = window.HTMLVideoElement;
  if (typeof Media !== 'function' || typeof Video !== 'function') return;

  // How long after the visitor asked a play still counts as asked for, in milliseconds.
  const ASKED_FOR = 5000;
  // How far a finger may move, in CSS pixels, and still be tapping and not scrolling.
  const TAP_SLOP = 10;
  // The name of what frames tell each other (see below).
  const KEY = 'tollgate-asked';

  const play = Media.prototype.play;
  const pause = Media.prototype.pause;
  const now = () => Date.now();
  // When the visitor last asked, here or in the page around this frame.
  let askedAt = -Infinity;
  // Where a finger went down, while it is down and has not moved.
  let finger = null;
  // The videos the visitor has started.
  const started = new WeakSet();
  // Muted loops that were stopped before it was known whether they have sound.
  const undecided = new WeakSet();

  const tell = (target, value) => {
    try {
      target.postMessage({ [KEY]: value }, '*');
    } catch (error) {
      // A window that is gone.
    }
  };

  // The visitor asked, `age` milliseconds ago. The frames of the page are told: a tap on
  // a page's own play button is often answered by a player in a frame.
  const asked = (age) => {
    const at = now() - age;
    if (at <= askedAt) return;
    askedAt = at;
    for (let index = 0; index < window.frames.length; index += 1) {
      tell(window.frames[index], age);
    }
  };

  const listen = (type, handler) => {
    window.addEventListener(
      type,
      (event) => {
        // Not the events a page makes up itself.
        if (event.isTrusted) handler(event);
      },
      { capture: true, passive: true }
    );
  };
  // A finger: down, then up where it went down, is a tap. One that moves, or that the
  // browser takes over to scroll the page, is not. Players act on touch events or on
  // pointer events, and some at the start of a tap, so both kinds are followed and a
  // finger that is down and still counts as asking already.
  const down = (point) => {
    finger = point ? { x: point.clientX, y: point.clientY } : null;
  };
  const moved = (point) => {
    if (!finger || !point) return;
    const far = Math.max(Math.abs(point.clientX - finger.x), Math.abs(point.clientY - finger.y));
    if (far > TAP_SLOP) finger = null;
  };
  const up = () => {
    if (finger) asked(0);
    finger = null;
  };
  const gone = () => {
    finger = null;
  };
  listen('touchstart', (event) => down(event.touches.length === 1 ? event.touches[0] : null));
  listen('touchmove', (event) => moved(event.touches[0]));
  listen('touchend', up);
  listen('touchcancel', gone);
  const byFinger = (event) => event.pointerType === 'touch';
  listen('pointerdown', (event) => {
    if (!byFinger(event)) asked(0);
    else if (event.isPrimary) down(event);
  });
  listen('pointermove', (event) => {
    if (byFinger(event) && event.isPrimary) moved(event);
  });
  listen('pointerup', (event) => {
    if (byFinger(event) && event.isPrimary) up();
  });
  listen('pointercancel', (event) => {
    if (byFinger(event)) gone();
  });
  // A mouse, a trackpad, a keyboard.
  listen('mousedown', () => asked(0));
  listen('click', () => asked(0));
  listen('keydown', () => asked(0));

  // Frames. A frame cannot see a tap on the page around it, so it asks that page when it
  // starts, and is told of every later one. These messages are the script's own and are
  // kept from the page's listeners.
  window.addEventListener(
    'message',
    (event) => {
      const data = event.data;
      if (data === null || typeof data !== 'object' || !(KEY in data)) return;
      event.stopImmediatePropagation();
      const value = data[KEY];
      if (value === '?') {
        const age = now() - askedAt;
        if (event.source && age < ASKED_FOR) tell(event.source, age);
      } else if (typeof value === 'number' && value >= 0 && event.source === window.parent) {
        asked(value);
      }
    },
    true
  );
  if (window.parent !== window) tell(window.parent, '?');

  const isStream = (video) => {
    try {
      return typeof MediaStream === 'function' && video.srcObject instanceof MediaStream;
    } catch (error) {
      return false;
    }
  };

  // Whether a video is a silent clip that loops: true, false, or null while its tracks
  // are not known yet.
  const isSilentLoop = (video) => {
    if (!video.loop || !video.muted) return false;
    const tracks = video.audioTracks;
    if (tracks && typeof tracks.length === 'number') {
      return video.readyState < Media.HAVE_METADATA ? null : tracks.length === 0;
    }
    if (typeof video.mozHasAudio === 'boolean') {
      return video.readyState < Media.HAVE_METADATA ? null : !video.mozHasAudio;
    }
    // A browser that does not say what tracks a video has: one without controls, muted
    // and looping, is taken for a picture.
    return !video.controls;
  };

  const may = (video) => {
    if (started.has(video)) return true;
    if (finger || now() - askedAt < ASKED_FOR) {
      started.add(video);
      return true;
    }
    if (isStream(video)) return true;
    const silent = isSilentLoop(video);
    if (silent === null) undecided.add(video);
    return silent === true;
  };

  const refuse = () =>
    Promise.reject(
      new DOMException(
        'The request is not allowed by the user agent or the platform in the current context.',
        'NotAllowedError'
      )
    );

  // A page's call. A proxy, so that the function still looks like the browser's own.
  Media.prototype.play = new Proxy(play, {
    apply(target, self, args) {
      if (self instanceof Video && !may(self)) return refuse();
      return Reflect.apply(target, self, args);
    },
  });

  // A video that the browser starts itself, for its `autoplay` attribute: no call to
  // refuse, so it is paused as it starts, before it has shown a frame.
  document.addEventListener(
    'play',
    (event) => {
      const video = event.target;
      if (video instanceof Video && !may(video)) pause.call(video);
    },
    true
  );

  // A muted loop that was stopped before its tracks were known, and has none with sound.
  document.addEventListener(
    'loadedmetadata',
    (event) => {
      const video = event.target;
      if (!(video instanceof Video) || !undecided.has(video)) return;
      undecided.delete(video);
      if (video.paused && isSilentLoop(video) === true) {
        Promise.resolve(play.call(video)).catch(() => {});
      }
    },
    true
  );
})();
