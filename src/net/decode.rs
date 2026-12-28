//! Content codings: undoing the `Content-Encoding` of a response body (RFC 9110 §8.4).
//!
//! The fetcher decodes bodies itself rather than leaving it to the HTTP client, which reads only
//! the first `Content-Encoding` field line and compares it case-sensitively: `GZIP` went through
//! undecoded, and `gzip` on two lines was decoded once with both lines dropped, handing the
//! caller gzip bytes labelled as plain ones.
//!
//! [`codings`] reads the codings in the order they were applied, every field line and every
//! list member of one, case-insensitively. [`decode`] undoes them, last applied first. A list
//! with a coding this module cannot undo is not decoded at all: the body and its header reach
//! the caller as they came, so the caller can tell.

use crate::net::transport::{TransportError, TransportErrorKind};
use crate::net::types::NetError;
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder};
use bytes::Bytes;
use futures_util::stream::{self, BoxStream, StreamExt, TryStreamExt};
use http::{header, HeaderMap};
use std::future::Future;
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use tokio::io::{AsyncBufRead, AsyncRead, BufReader, ReadBuf};
use tokio::time::Instant;
use tokio_util::io::{ReaderStream, StreamReader};

/// A content coding [`decode`] can undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    /// `gzip`, or its alias `x-gzip` (RFC 9110 §8.4.1.3).
    Gzip,
    /// `deflate`: the zlib format (RFC 9110 §8.4.1.2).
    Deflate,
    /// `br` (RFC 7932).
    Brotli,
}

/// Most codings [`decode`] undoes on one body. It nests a decoder per coding, and a list of
/// thousands overflows the stack on the first read. No server applies more than two or three.
const MAX_CODINGS: usize = 8;

/// Bytes the decoders of a body take in and give out, all together, before the runtime gets a
/// turn. A decoder reads on until it has output, and one that reads from another decoder never
/// has to wait for input.
const TURN: u64 = 64 * 1024;

/// Bytes the decoders of a body may take in, all together, before there is any output.
const MAX_INPUT_AHEAD: u64 = 1024 * 1024;

/// Bytes the decoders of a body may take in, all together, per byte of output, on top of
/// [`MAX_INPUT_AHEAD`]. Coded data is hardly ever larger than what it decodes to, so
/// [`MAX_CODINGS`] layers of it stay far below this. Gzip members of one byte each take 21.
const MAX_INPUT_PER_OUTPUT: u64 = 64;

/// The codings applied to a body, in the order they were applied, read from every
/// `Content-Encoding` field line (RFC 9110 §5.3, §8.4) and compared case-insensitively
/// (§8.4.1). `identity` is no coding. `None` when one of them is not a coding [`decode`] can
/// undo, a line is not text, or there are more than [`MAX_CODINGS`]: such a body cannot be
/// decoded, and is passed on as it is.
pub(crate) fn codings(headers: &HeaderMap) -> Option<Vec<Coding>> {
    let mut out = Vec::new();
    for line in headers.get_all(header::CONTENT_ENCODING) {
        for member in line.to_str().ok()?.split(',') {
            let member = member.trim();
            if member.is_empty() || member.eq_ignore_ascii_case("identity") {
                continue;
            }
            out.push(
                if member.eq_ignore_ascii_case("gzip") || member.eq_ignore_ascii_case("x-gzip") {
                    Coding::Gzip
                } else if member.eq_ignore_ascii_case("deflate") {
                    Coding::Deflate
                } else if member.eq_ignore_ascii_case("br") {
                    Coding::Brotli
                } else {
                    return None;
                },
            );
            if out.len() > MAX_CODINGS {
                return None;
            }
        }
    }
    Some(out)
}

/// `body` with `codings` undone, last applied first. A body with no bytes at all is left empty:
/// there is nothing to decode, and a decoder would take it for a truncated stream. A body the
/// decoders reject ends in a [`TransportErrorKind::Decode`] error; an error of the body itself
/// comes through as it was.
///
/// Input that decodes to nothing, such as empty gzip members, can expand a thousandfold in every
/// layer. Decoders that take in far more than comes out end the body in a `Decode` error, and the
/// stream is pending now and then while it decodes, so that a timeout or a cancellation next to
/// it gets its turn.
///
/// The client checks its request timeout only when it is asked for more of the body, and the
/// decoders can work on for long after they have all of it. So a decoded body ends in a timeout
/// at `deadline` by itself.
pub(crate) fn decode(
    body: BoxStream<'static, Result<Bytes, NetError>>,
    codings: Vec<Coding>,
    deadline: Option<Instant>,
) -> BoxStream<'static, Result<Bytes, NetError>> {
    if codings.is_empty() {
        return body;
    }
    stream::once(async move {
        let mut body = body;
        // Wait for the first bytes, so an empty body never reaches a decoder.
        let first = loop {
            match body.next().await {
                Some(Ok(chunk)) if chunk.is_empty() => continue,
                other => break other,
            }
        };
        let body = match first {
            None => return stream::empty().boxed(),
            Some(Err(e)) => return stream::iter([Err(e)]).boxed(),
            Some(Ok(chunk)) => stream::iter([Ok(chunk)]).chain(body),
        };
        let mut reader: Box<dyn AsyncBufRead + Send + Unpin> =
            Box::new(StreamReader::new(body.map_err(|e| e.to_io())));
        let progress = Arc::new(Progress::default());
        for coding in codings.into_iter().rev() {
            let input = Input {
                reader,
                progress: progress.clone(),
            };
            reader = match coding {
                Coding::Gzip => {
                    let mut decoder = GzipDecoder::new(input);
                    // A gzip body may be several members back to back (RFC 1952 §2.2).
                    decoder.multiple_members(true);
                    Box::new(BufReader::new(decoder))
                }
                Coding::Deflate => Box::new(BufReader::new(ZlibDecoder::new(input))),
                Coding::Brotli => Box::new(BufReader::new(BrotliDecoder::new(input))),
            };
        }
        let mut decoded = ReaderStream::new(reader).map_err(decode_error);
        // Paused here and not by the layer that did the work: a decoder that has output returns
        // it when its input is pending, and the pause would be lost.
        let decoded = stream::poll_fn(move |cx| {
            if !progress.turn_is_over() {
                if let Poll::Ready(item) = decoded.poll_next_unpin(cx) {
                    if let Some(Ok(ref chunk)) = item {
                        progress.gave_out(chunk.len());
                    }
                    return Poll::Ready(item);
                }
            }
            if progress.turn_is_over() {
                progress.turn.store(0, Ordering::Relaxed);
                // Not a plain wake: that would put the task back in the queue ahead of the timers.
                let _ = pin!(tokio::task::yield_now()).poll(cx);
            }
            Poll::Pending
        });
        match deadline {
            Some(deadline) => until(deadline, decoded.boxed()),
            None => decoded.boxed(),
        }
    })
    .flatten()
    .boxed()
}

/// `body`, ended by a timeout at `deadline`.
fn until(
    deadline: Instant,
    body: BoxStream<'static, Result<Bytes, NetError>>,
) -> BoxStream<'static, Result<Bytes, NetError>> {
    stream::try_unfold(body, move |mut body| async move {
        tokio::select! {
            // The deadline first: a body with output on every poll would win half the time.
            biased;
            _ = tokio::time::sleep_until(deadline) => Err(NetError::Transport(
                TransportError::new(
                    TransportErrorKind::Timeout,
                    "request timed out before the body was decoded",
                ),
            )),
            chunk = body.try_next() => Ok(chunk?.map(|chunk| (chunk, body))),
        }
    })
    .boxed()
}

/// How far the decoders of a body are, in bytes.
#[derive(Default)]
struct Progress {
    // Taken in by all decoders.
    taken: AtomicU64,
    // Given out by the last one.
    output: AtomicU64,
    // Both of these since the last pause.
    turn: AtomicU64,
}

impl Progress {
    fn took_in(&self, bytes: usize) {
        self.taken.fetch_add(bytes as u64, Ordering::Relaxed);
        self.turn.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn gave_out(&self, bytes: usize) {
        self.output.fetch_add(bytes as u64, Ordering::Relaxed);
        self.turn.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    fn turn_is_over(&self) -> bool {
        self.turn.load(Ordering::Relaxed) >= TURN
    }

    /// Whether the decoders have taken in too much for what came out.
    fn is_over_limit(&self) -> bool {
        let output = self.output.load(Ordering::Relaxed);
        let allowed = MAX_INPUT_AHEAD.saturating_add(output.saturating_mul(MAX_INPUT_PER_OUTPUT));
        self.taken.load(Ordering::Relaxed) > allowed
    }
}

/// What a decoder reads from: `reader`, but pending once the turn is over, and an error once the
/// decoders have taken in too much.
struct Input {
    reader: Box<dyn AsyncBufRead + Send + Unpin>,
    progress: Arc<Progress>,
}

impl AsyncBufRead for Input {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.progress.is_over_limit() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "coded body decodes to next to nothing",
            )));
        }
        // `decode` starts the next turn, and wakes the task for it.
        if this.progress.turn_is_over() {
            return Poll::Pending;
        }
        Pin::new(&mut this.reader).poll_fill_buf(cx)
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        this.progress.took_in(amt);
        Pin::new(&mut this.reader).consume(amt);
    }
}

impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let available = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = available.len().min(buf.remaining());
        buf.put_slice(&available[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

/// An error out of the decoders: the body's own error when it carries one, and otherwise the
/// decoders' rejection of the bytes.
fn decode_error(e: std::io::Error) -> NetError {
    match NetError::from(e) {
        NetError::Io(e) => NetError::Transport(TransportError::new(
            TransportErrorKind::Decode,
            e.to_string(),
        )),
        carried => carried,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use std::io::Write;

    fn headers(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for line in lines {
            h.append(header::CONTENT_ENCODING, line.parse().unwrap());
        }
        h
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    async fn run(chunks: Vec<Vec<u8>>, codings: Vec<Coding>) -> Result<Vec<u8>, NetError> {
        let body = stream::iter(chunks.into_iter().map(|c| Ok(Bytes::from(c)))).boxed();
        let mut out = Vec::new();
        let mut decoded = decode(body, codings, None);
        while let Some(chunk) = decoded.next().await {
            out.extend_from_slice(&chunk?);
        }
        Ok(out)
    }

    /// RFC 9110 §8.4: the codings in the order they were applied, over every field line and
    /// every list member; §8.4.1: case-insensitive, `x-gzip` is `gzip`, `identity` is none.
    #[test]
    fn codings_are_read_from_every_line_in_order() {
        use Coding::*;
        assert_eq!(codings(&headers(&[])), Some(vec![]));
        assert_eq!(codings(&headers(&["GZIP"])), Some(vec![Gzip]));
        assert_eq!(codings(&headers(&["gzip, br"])), Some(vec![Gzip, Brotli]));
        assert_eq!(
            codings(&headers(&["deflate", "X-Gzip"])),
            Some(vec![Deflate, Gzip])
        );
        assert_eq!(
            codings(&headers(&["identity", " gzip ,"])),
            Some(vec![Gzip])
        );
    }

    /// RFC 9110 §8.4: a coding that cannot be undone leaves the body as it is, whatever else
    /// the list holds.
    #[test]
    fn an_unknown_coding_is_not_decoded() {
        assert_eq!(codings(&headers(&["gzip, x-frob"])), None);
        assert_eq!(codings(&headers(&["zstd"])), None);
    }

    /// A list past the cap is not decoded: one decoder per coding would overflow the stack.
    #[test]
    fn too_many_codings_are_not_decoded() {
        let at_cap = ["gzip"; MAX_CODINGS].join(",");
        assert_eq!(
            codings(&headers(&[&at_cap])).map(|c| c.len()),
            Some(MAX_CODINGS)
        );
        let past_cap = ["gzip"; MAX_CODINGS + 1].join(",");
        assert_eq!(codings(&headers(&[&past_cap])), None);
        assert_eq!(codings(&headers(&[&at_cap, "br"])), None);
        let identities = ["identity"; 100].join(",");
        assert_eq!(
            codings(&headers(&[&identities, "gzip"])),
            Some(vec![Coding::Gzip])
        );
    }

    /// The last coding applied is undone first: `gzip` over `deflate`, on two lines.
    #[tokio::test]
    async fn codings_are_undone_last_applied_first() {
        let plain = b"twice coded".to_vec();
        let coded = gz(&zlib(&plain));
        let half = coded.len() / 2;
        let chunks = vec![coded[..half].to_vec(), coded[half..].to_vec()];
        let codings = codings(&headers(&["deflate", "gzip"])).unwrap();
        assert_eq!(run(chunks, codings).await.unwrap(), plain);
    }

    /// A gzip layer over `mib` MiB of `unit` repeated, a member per MiB.
    fn gz_of_repeated(unit: &[u8], mib: usize) -> Vec<u8> {
        gz(&unit.repeat((1 << 20) / unit.len())).repeat(mib)
    }

    /// Input that decodes to nothing ends in an error, whichever coding it is in.
    #[tokio::test]
    async fn a_body_that_decodes_to_nothing_is_refused() {
        let refused = |result: &Result<Vec<u8>, NetError>| match result {
            Err(NetError::Transport(t)) => t.kind == TransportErrorKind::Decode,
            _ => false,
        };
        // Stored deflate blocks of no bytes (RFC 1951 §3.2.4), brotli metadata blocks of no
        // bytes (RFC 7932 §9.2), and gzip members of no bytes.
        let blocks = [
            gz(&[0x78, 0x01]),
            gz_of_repeated(&[0x00, 0x00, 0x00, 0xff, 0xff], 4),
            gz(&[0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01]),
        ]
        .concat();
        let metadata = [gz(&[0x0c]), gz_of_repeated(&[0x06], 4), gz(&[0x03])].concat();
        let members = gz_of_repeated(&gz(b""), 4);
        for (inner, body) in [
            (Coding::Deflate, blocks),
            (Coding::Brotli, metadata),
            (Coding::Gzip, members.clone()),
        ] {
            let result = run(vec![body], vec![inner, Coding::Gzip]).await;
            assert!(refused(&result), "{inner:?}: {result:?}");
        }
        let result = run(vec![gz(&members)], vec![Coding::Gzip; 3]).await;
        assert!(refused(&result), "{result:?}");

        // The limit is on all layers together. In here the innermost takes in 200 KB of empty
        // members, each byte of them in a member of its own.
        let unit: Vec<u8> = gz(b"").iter().flat_map(|b| gz(&[*b])).collect();
        let result = run(vec![gz(&gz_of_repeated(&unit, 4))], vec![Coding::Gzip; 4]).await;
        assert!(refused(&result), "{result:?}");
    }

    /// Others get a turn while a body decodes without output, though all its input is there.
    #[tokio::test]
    async fn decoding_gives_the_runtime_a_turn() {
        let members = gz(&gz(b"").repeat(500_000 / 20));
        let body = stream::iter([Ok(Bytes::from(members))]).boxed();
        let mut decoded = decode(body, vec![Coding::Gzip; 2], None);
        let mut turns = 0;
        let end = std::future::poll_fn(|cx| {
            let polled = decoded.poll_next_unpin(cx);
            turns += usize::from(polled.is_pending());
            polled
        })
        .await;
        assert!(end.is_none(), "{end:?}");
        assert!(turns >= 5, "{turns} turns");

        // Also when there is output all the time: a byte per member, and a single coding.
        let zeros = vec![0; 1 << 20];
        for (body, codings) in [
            (gz(&gz(b"x").repeat(25_000)), vec![Coding::Gzip; 2]),
            (gz(&zeros), vec![Coding::Gzip]),
        ] {
            let body = stream::iter([Ok(Bytes::from(body))]).boxed();
            let mut decoded = decode(body, codings, None);
            let mut turns = 0;
            while let Some(chunk) = std::future::poll_fn(|cx| {
                let polled = decoded.poll_next_unpin(cx);
                turns += usize::from(polled.is_pending());
                polled
            })
            .await
            {
                chunk.unwrap();
            }
            assert!(turns >= 5, "{turns} turns");
        }
    }

    /// A cancellation next to the body gets through while it decodes.
    #[tokio::test]
    async fn a_cancel_stops_the_decoding() {
        let members = gz(&gz(b"").repeat(500_000 / 20));
        let body = stream::iter([Ok(Bytes::from(members))]).boxed();
        let mut decoded = decode(body, vec![Coding::Gzip; 2], None);
        let cancel = tokio_util::sync::CancellationToken::new();
        // Runs once the test itself is pending.
        tokio::spawn({
            let cancel = cancel.clone();
            async move { cancel.cancel() }
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            end = decoded.next() => panic!("decoded to the end: {end:?}"),
        }
    }

    /// Bodies with little output for their input, and coded ones that did not get smaller.
    #[tokio::test]
    async fn a_body_that_codes_badly_is_decoded() {
        let few = gz(b"").repeat(1000);
        assert_eq!(run(vec![few], vec![Coding::Gzip]).await.unwrap(), b"");

        let bytes = gz_of_repeated(&gz(b"x"), 3);
        let count = 3 * ((1 << 20) / gz(b"x").len());
        let out = run(vec![bytes], vec![Coding::Gzip; 2]).await.unwrap();
        assert_eq!(out, vec![b'x'; count]);

        // xorshift, so that it does not compress
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let noise: Vec<u8> = (0..400_000)
            .flat_map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()
            })
            .collect();
        let coded = gz(&zlib(&noise));
        assert!(coded.len() > noise.len());
        let out = run(vec![coded], vec![Coding::Deflate, Coding::Gzip]).await;
        assert!(out.unwrap() == noise);
    }

    /// An empty body stays empty; a decoder would take it for a cut-off stream.
    #[tokio::test]
    async fn an_empty_body_is_not_decoded() {
        let chunks = vec![Vec::new(), Vec::new()];
        assert_eq!(run(chunks, vec![Coding::Gzip]).await.unwrap(), b"");
    }

    /// Bytes the decoder rejects are a `Decode` transport error; the body's own error is kept.
    #[tokio::test]
    async fn errors_are_told_apart() {
        let err = run(vec![b"not gzip".to_vec()], vec![Coding::Gzip])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, NetError::Transport(t) if t.kind == TransportErrorKind::Decode),
            "{err:?}"
        );
        let body = stream::iter([
            Ok(Bytes::from(gz(b"abc")[..4].to_vec())),
            Err(NetError::Timeout("idle".into())),
        ])
        .boxed();
        let mut decoded = decode(body, vec![Coding::Gzip], None);
        let mut last = None;
        while let Some(item) = decoded.next().await {
            if let Err(e) = item {
                last = Some(e);
            }
        }
        assert!(matches!(last, Some(NetError::Timeout(_))), "{last:?}");
    }
}
