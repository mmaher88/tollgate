//! Adding a few bytes of markup to an HTML response while it streams through.
//!
//! The markup goes right after the `<head>` tag, or, when the page has none, before its
//! first tag or text, where the HTML parser makes a `<head>` for it. Only the start of the
//! page is held back to find that place, at most [`SCAN_LIMIT`]; a page that does not show
//! it by then, or that does not look like HTML, passes unchanged. A gzip body is decoded
//! on the way and sent on decoded.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes, BytesMut};
use hyper::HeaderMap;
use hyper::body::Frame;

use crate::body::{Body, BodyError};
use crate::gunzip::Gunzip;

/// How much of a page is held back at most while looking for the place to add to. A
/// `<head>` tag comes within the first few hundred bytes of almost every page; comments
/// (licenses, banners) before it are what this leaves room for.
pub(crate) const SCAN_LIMIT: usize = 64 * 1024;
/// The decoded bytes of a gzip body are produced this many at a time, however far the
/// compressed bytes at hand would unfold.
const DECODE_CHUNK: usize = 16 * 1024;

/// What [`place`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// Add at this offset.
    At(usize),
    /// Not known from these bytes: more are needed.
    More,
    /// Nowhere: this is not HTML as a browser's parser expects it.
    Nowhere,
}

/// Where in the start of a page to add markup; `end` says that `page` is all of it.
///
/// Skips what may come before `<head>`: a byte order mark, white space, comments, the
/// doctype, processing instructions and the `<html>` tag. A page in UTF-16 or one that does
/// not start with markup gets [`Place::Nowhere`].
pub(crate) fn place(page: &[u8], end: bool) -> Place {
    // At the end, whatever is cut short stays after the addition.
    let cut = |at: usize| if end { Place::At(at) } else { Place::More };
    let mut at = 0;
    if page.starts_with(&[0xfe, 0xff]) || page.starts_with(&[0xff, 0xfe]) {
        return Place::Nowhere;
    }
    if page.starts_with(&[0xef, 0xbb, 0xbf]) {
        at = 3;
    } else if page.len() < 3 && !end {
        return Place::More;
    }
    // True once a doctype, a comment or `<html>` was seen: text after them belongs to the
    // page's body, and the addition goes before it.
    let mut markup = false;
    loop {
        while page.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        let rest = &page[at..];
        if rest.is_empty() {
            // A page that holds nothing stays that way.
            return if end && !markup {
                Place::Nowhere
            } else {
                cut(at)
            };
        }
        if rest[0] != b'<' {
            return if markup {
                Place::At(at)
            } else {
                Place::Nowhere
            };
        }
        let skipped = if is_prefix(rest, b"<!--") {
            if rest.len() < 4 {
                return cut(at);
            }
            comment_end(rest)
        } else if rest.starts_with(b"<!") || rest.starts_with(b"<?") {
            // A doctype or a bogus comment: both end at the first `>`, quoted or not.
            rest.iter().position(|&b| b == b'>').map(|end| end + 1)
        } else {
            let name_end = rest[1..]
                .iter()
                .position(|b| !b.is_ascii_alphanumeric())
                .map(|end| end + 1);
            let Some(name_end) = name_end else {
                // The name may go on: `<he` could become `<head>` or `<header>`.
                return cut(at);
            };
            let name = &rest[1..name_end];
            let html = name.eq_ignore_ascii_case(b"html");
            if !html && !name.eq_ignore_ascii_case(b"head") {
                return Place::At(at);
            }
            match tag_end(rest, name_end) {
                Some(end) if html => Some(end),
                Some(end) => return Place::At(at + end),
                None => None,
            }
        };
        match skipped {
            Some(skipped) => at += skipped,
            None => return cut(at),
        }
        markup = true;
    }
}

/// True when `bytes` starts with `prefix`, or is the start of it.
fn is_prefix(bytes: &[u8], prefix: &[u8]) -> bool {
    let len = bytes.len().min(prefix.len());
    bytes[..len] == prefix[..len]
}

/// The length of the comment that `rest` starts with (`<!--` included), if it ends.
fn comment_end(rest: &[u8]) -> Option<usize> {
    // `<!-->` and `<!--->` are whole comments.
    if rest[4..].starts_with(b">") {
        return Some(5);
    }
    if rest[4..].starts_with(b"->") {
        return Some(6);
    }
    let mut from = 4;
    loop {
        let dashes = from + rest[from..].windows(2).position(|pair| pair == b"--")?;
        match rest.get(dashes + 2..)? {
            [b'>', ..] => return Some(dashes + 3),
            [b'!', b'>', ..] => return Some(dashes + 4),
            [] | [b'!'] => return None,
            _ => from = dashes + 1,
        }
    }
}

/// The length of the tag that `tag` starts with, given where its name ends, if it ends:
/// up to the first `>` that is not inside a quoted attribute value.
fn tag_end(tag: &[u8], name_end: usize) -> Option<usize> {
    let mut after_equals = false;
    let mut at = name_end;
    while at < tag.len() {
        match tag[at] {
            b'>' => return Some(at + 1),
            quote @ (b'"' | b'\'') if after_equals => {
                at += 1 + tag[at + 1..].iter().position(|&b| b == quote)?;
                after_equals = false;
            }
            b'=' => after_equals = true,
            b if b.is_ascii_whitespace() => {}
            _ => after_equals = false,
        }
        at += 1;
    }
    None
}

/// A response body with `addition` put in at the [`place`] for it.
pub(crate) struct Injected {
    inner: Body,
    /// Decodes the body when it is gzip.
    gunzip: Option<Gunzip>,
    /// Bytes of the body not decoded yet.
    encoded: Bytes,
    /// The last decoding filled its buffer, so more decoded bytes may be waiting.
    decoded_waiting: bool,
    scratch: Box<[u8]>,
    /// The start of the page, while the place is not found; `None` afterwards.
    start: Option<BytesMut>,
    addition: Bytes,
    /// Called once, when the addition goes in.
    on_added: Option<Box<dyn FnOnce() + Send>>,
    /// Ready for the client, in order.
    ready: VecDeque<Bytes>,
    trailers: Option<HeaderMap>,
    ended: bool,
}

impl Injected {
    /// `gzip` says that `inner` is gzip and comes out decoded.
    pub(crate) fn new(
        inner: Body,
        gzip: bool,
        addition: Bytes,
        on_added: impl FnOnce() + Send + 'static,
    ) -> Injected {
        Injected {
            inner,
            gunzip: gzip.then(Gunzip::new),
            encoded: Bytes::new(),
            decoded_waiting: false,
            scratch: if gzip {
                vec![0; DECODE_CHUNK].into_boxed_slice()
            } else {
                Box::default()
            },
            start: Some(BytesMut::new()),
            addition,
            on_added: Some(Box::new(on_added)),
            ready: VecDeque::new(),
            trailers: None,
            ended: false,
        }
    }

    /// Decodes some of `encoded`, at most [`DECODE_CHUNK`] decoded bytes.
    fn decode(&mut self) -> Result<(), BodyError> {
        let Some(gunzip) = &mut self.gunzip else {
            return Ok(());
        };
        let (read, written) = gunzip.decode(&self.encoded, &mut self.scratch)?;
        if read == 0 && written == 0 && !self.encoded.is_empty() {
            return Err("the gzip decoder stalled".into());
        }
        self.encoded.advance(read);
        self.decoded_waiting = written == self.scratch.len();
        if written > 0 {
            let decoded = Bytes::copy_from_slice(&self.scratch[..written]);
            self.take(decoded);
        }
        Ok(())
    }

    /// Takes the next bytes of the page.
    fn take(&mut self, page: Bytes) {
        let Some(start) = &mut self.start else {
            return self.ready.push_back(page);
        };
        start.extend_from_slice(&page);
        match place(start, false) {
            Place::More if start.len() < SCAN_LIMIT => {}
            Place::At(at) => self.release(Some(at)),
            Place::More | Place::Nowhere => self.release(None),
        }
    }

    /// Sends on the start of the page, with the addition at `at` if given.
    fn release(&mut self, at: Option<usize>) {
        let Some(start) = self.start.take() else {
            return;
        };
        let mut rest = start.freeze();
        if let Some(at) = at {
            let before = rest.split_to(at);
            if !before.is_empty() {
                self.ready.push_back(before);
            }
            self.ready.push_back(self.addition.clone());
            if let Some(on_added) = self.on_added.take() {
                on_added();
            }
        }
        if !rest.is_empty() {
            self.ready.push_back(rest);
        }
    }
}

impl hyper::body::Body for Injected {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = &mut *self;
        loop {
            if let Some(data) = this.ready.pop_front() {
                return Poll::Ready(Some(Ok(Frame::data(data))));
            }
            if !this.encoded.is_empty() || this.decoded_waiting {
                if let Err(e) = this.decode() {
                    return Poll::Ready(Some(Err(e)));
                }
                continue;
            }
            if this.ended {
                if let Some(start) = &this.start {
                    // The whole page is here and the place was not found.
                    let at = match place(start, true) {
                        Place::At(at) => Some(at),
                        Place::More | Place::Nowhere => None,
                    };
                    this.release(at);
                    continue;
                }
                let trailers = this
                    .trailers
                    .take()
                    .map(|trailers| Ok(Frame::trailers(trailers)));
                return Poll::Ready(trailers);
            }
            match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
                None => this.ended = true,
                Some(Err(e)) => return Poll::Ready(Some(Err(e))),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) if this.gunzip.is_some() => this.encoded = data,
                    Ok(data) => this.take(data),
                    Err(frame) => {
                        // Trailers end a body.
                        this.trailers = frame.into_trailers().ok();
                        this.ended = true;
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http_body_util::{BodyExt, StreamBody};
    use hyper::header::HeaderValue;

    use super::*;

    const ADDITION: &str = "<link>";

    /// `page` with a `^` where the addition goes; none for [`Place::Nowhere`].
    fn marked(page: &str) -> String {
        match place(page.as_bytes(), true) {
            Place::At(at) => format!("{}^{}", &page[..at], &page[at..]),
            Place::Nowhere => page.to_string(),
            Place::More => panic!("a whole page always has an answer: {page:?}"),
        }
    }

    #[test]
    fn the_addition_goes_right_after_the_head_tag() {
        for page in [
            "<head>^<meta charset=utf-8>",
            "<!doctype html><html><head>^<title>t</title></head><body>",
            "<!DOCTYPE html>\n<html lang=\"en\">\n<HEAD>^\n<meta charset=\"utf-8\">",
            "\u{feff}<!doctype html><html><head>^",
            "  \r\n<!-- a comment --> <!doctype html> <!-- another --><html>\n\t<head>^x",
            "<?xml version=\"1.0\"?><!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0//EN\" \
             \"http://www.w3.org/TR/xhtml1/DTD/xhtml1.dtd\"><html xmlns=\"x\"><head>^",
            "<html><head/>^<body>",
            "<head\n>^",
        ] {
            assert_eq!(marked(&page.replace('^', "")), page);
        }
    }

    #[test]
    fn a_quoted_attribute_value_may_hold_a_tag_end() {
        for page in [
            "<html data-a=\"<head>\" data-b='>'><head data-c = \">\" class=a>^<body>",
            // A quote that does not start a value is part of a name.
            "<html a\"><head b'>^<body>",
            "<html a=b\"><head>^",
        ] {
            assert_eq!(marked(&page.replace('^', "")), page);
        }
    }

    #[test]
    fn a_page_without_a_head_tag_gets_it_before_its_first_tag_or_text() {
        for page in [
            "<!doctype html>^<title>t</title><p>text",
            "<!doctype html><html>^<body class=a>",
            "<html>\n^<meta charset=utf-8>",
            "<!doctype html>\n^text",
            "<!-- c -->^<header>not head</header>",
            "^<body>",
            "^<p>",
            "<!doctype html>^</head>",
            "<!doctype html>^",
            "<!---><!--> ^<script>",
            "<!-- a -- b --!>^<p>",
        ] {
            assert_eq!(marked(&page.replace('^', "")), page);
        }
    }

    #[test]
    fn what_is_not_html_gets_nothing() {
        // The last two hold nothing: the addition would be the whole page.
        for page in ["{\"json\": true}", "plain text", "\u{feff}text", "", " \n "] {
            assert_eq!(place(page.as_bytes(), true), Place::Nowhere, "{page:?}");
        }
        // UTF-16, with either byte order.
        assert_eq!(place(&[0xff, 0xfe, b'<', 0], true), Place::Nowhere);
        assert_eq!(place(&[0xfe, 0xff, 0, b'<'], false), Place::Nowhere);
    }

    #[test]
    fn a_page_cut_anywhere_asks_for_more_until_the_place_shows() {
        let page = "\u{feff}<!-- c --> <!doctype html>\n<html lang='>'>\n <head class=\"a\">";
        let whole = page.len();
        for cut in 0..whole {
            assert_eq!(place(&page.as_bytes()[..cut], false), Place::More, "{cut}");
        }
        assert_eq!(place(page.as_bytes(), false), Place::At(whole));
        // Without a head tag: the tag's name has to end before it is known not to be one.
        assert_eq!(place(b"<!doctype html><he", false), Place::More);
        assert_eq!(place(b"<!doctype html><header", false), Place::More);
        assert_eq!(place(b"<!doctype html><header>", false), Place::At(15));
        // And at the end of the page, what is cut short stays after the addition.
        assert_eq!(place(b"<!doctype html><he", true), Place::At(15));
        assert_eq!(place(b"<!doctype html><!-- open", true), Place::At(15));
        assert_eq!(place(b"<html><head class=\"", true), Place::At(6));
    }

    /// A body of these frames, as the upstream pool would hand it over.
    fn body(frames: Vec<Frame<Bytes>>) -> Body {
        StreamBody::new(Frames(frames.into()))
            .map_err(|never: std::convert::Infallible| match never {})
            .boxed_unsync()
    }

    struct Frames(VecDeque<Frame<Bytes>>);

    impl futures_core::Stream for Frames {
        type Item = Result<Frame<Bytes>, std::convert::Infallible>;

        fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.0.pop_front().map(Ok))
        }
    }

    fn pieces(page: &[u8], size: usize) -> Vec<Frame<Bytes>> {
        page.chunks(size)
            .map(|piece| Frame::data(Bytes::copy_from_slice(piece)))
            .collect()
    }

    /// The body `frames` make with the addition, how often it was added, and the trailers.
    async fn injected(
        frames: Vec<Frame<Bytes>>,
        gzip: bool,
    ) -> Result<(Vec<u8>, usize, Option<HeaderMap>), BodyError> {
        let added = Arc::new(AtomicUsize::new(0));
        let counter = added.clone();
        let body = Injected::new(body(frames), gzip, Bytes::from(ADDITION), move || {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        let collected = body.collect().await?;
        let trailers = collected.trailers().cloned();
        Ok((
            collected.to_bytes().to_vec(),
            added.load(Ordering::SeqCst),
            trailers,
        ))
    }

    fn long_page() -> String {
        let mut page = String::from("<!doctype html><html><head><meta charset=utf-8></head><body>");
        for i in 0..20_000 {
            page.push_str(&format!("<p class=\"c{}\">paragraph {i}</p>\n", i % 53));
        }
        page
    }

    #[tokio::test]
    async fn the_page_streams_through_with_the_addition_however_it_is_cut() {
        let page = long_page();
        let expected = page.replacen("<head>", "<head><link>", 1);
        for size in [1, 7, 4096, page.len()] {
            let (body, added, _) = injected(pieces(page.as_bytes(), size), false)
                .await
                .unwrap();
            assert!(body == expected.as_bytes(), "{size}");
            assert_eq!(added, 1, "{size}");
        }
    }

    #[tokio::test]
    async fn a_gzip_page_comes_out_decoded_with_the_addition() {
        let page = long_page();
        let expected = page.replacen("<head>", "<head><link>", 1);
        let mut encoded = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        encoded.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(page.as_bytes(), 6));
        encoded.extend_from_slice(&[0; 8]);
        // The page is far longer than its compressed form: one piece unfolds into many.
        assert!(encoded.len() * 5 < page.len());
        for size in [1, 300, encoded.len()] {
            let (body, added, _) = injected(pieces(&encoded, size), true).await.unwrap();
            assert!(body == expected.as_bytes(), "{size}");
            assert_eq!(added, 1, "{size}");
        }
        // Damaged data fails the body instead of ending it early: a second member whose
        // first block is of the reserved type.
        encoded.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 0x07, 0, 0, 0]);
        assert!(injected(pieces(&encoded, 300), true).await.is_err());
    }

    #[tokio::test]
    async fn a_page_that_does_not_show_the_place_passes_unchanged() {
        // Not HTML.
        let (body, added, _) = injected(pieces(b"{\"a\": 1}", 3), false).await.unwrap();
        assert_eq!((body.as_slice(), added), (&b"{\"a\": 1}"[..], 0));
        // A comment longer than the limit before anything else.
        let page = format!("<!--{}--><head>", "x".repeat(SCAN_LIMIT + 2000));
        let (body, added, _) = injected(pieces(page.as_bytes(), 1000), false)
            .await
            .unwrap();
        assert!(body == page.as_bytes());
        assert_eq!(added, 0);
        // An empty body stays empty.
        let (body, added, _) = injected(Vec::new(), false).await.unwrap();
        assert_eq!((body.len(), added), (0, 0));
    }

    #[tokio::test]
    async fn a_short_page_is_decided_at_its_end_and_trailers_follow() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-checked", HeaderValue::from_static("yes"));
        let mut frames = pieces(b"<!doctype html><html>", 4);
        frames.push(Frame::trailers(trailers.clone()));
        let (body, added, got) = injected(frames, false).await.unwrap();
        assert_eq!(body, b"<!doctype html><html><link>");
        assert_eq!(added, 1);
        assert_eq!(got, Some(trailers));
    }
}
