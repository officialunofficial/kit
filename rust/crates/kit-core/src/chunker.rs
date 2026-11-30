//! `FastCDC` content-defined chunker.
//!
//! Spec reference: `docs/specs/SPEC-FASTCDC.md`. Frozen v1 parameters:
//!
//! * Gear seed: ASCII `"KITFCDC"` interpreted as a big-endian `u64`
//!   (`0x004B_4954_4643_4443`). Splitmix64-derived 256-entry table.
//! * `MIN_SIZE = 16 KiB`, `AVG_SIZE = 64 KiB`, `MAX_SIZE = 256 KiB`.
//! * `MASK_S = 0x0001_FFFF` (strict, used while `i < AVG_SIZE`).
//! * `MASK   = 0x0000_FFFF` (informative; not used directly — we only
//!   need the strict and loose masks at runtime).
//! * `MASK_L = 0x0000_7FFF` (loose, used while `AVG_SIZE <= i < MAX_SIZE`).
//! * Rolling hash: `h = (h << 1) +% gear[byte]`. Cut when `(h & mask) == 0`,
//!   else force a cut at `MAX_SIZE`. Never cut before `MIN_SIZE`.
//!
//! The spec hard-codes the masks; we pin them as constants here so any
//! accidental change lights up in the golden tests immediately.
//!
//! All chunk boundaries are fully determined by the input bytes plus the
//! constants above. Any change breaks `chunked_blob` reproducibility
//! (see `SPEC-FASTCDC.md` §2 determinism contract).
//!
//! `FastCDC` v2 (SPEC-FASTCDC §11) keeps the gear table and the sizes and
//! swaps in [`MASK_S_V2`] and [`MASK_L_V2`]. A manifest names it with
//! [`CHUNK_SIZE_FASTCDC_V2`]. A repository names the chunker its writers
//! use in its `chunker` file; see [`Chunker`].

use crate::object::KitError;

/// Frozen splitmix64 seed for v1 — ASCII `"KITFCDC"` as big-endian u64.
///
/// The seed sets the chunk boundaries, so every chunked blob id depends on
/// it. Do not change it.
pub const SEED: u64 = 0x004B_4954_4643_4443;

/// Minimum chunk size (`16 KiB`). `cut` will not return a value below
/// this for non-final chunks.
pub const MIN_SIZE: usize = 0x4000;
/// Average target chunk size (`64 KiB`). The mask transition from strict
/// to loose happens here.
pub const AVG_SIZE: usize = 0x10000;
/// Maximum chunk size (`256 KiB`). `cut` always returns at most this.
pub const MAX_SIZE: usize = 0x40000;

/// Strict mask (used while `i < AVG_SIZE`). Fewer cuts → bias the chunker
/// toward `AVG_SIZE`.
pub const MASK_S: u64 = 0x0001_FFFF;
/// Loose mask (used while `AVG_SIZE <= i < MAX_SIZE`). More cuts → avoid
/// running into the `MAX_SIZE` forced boundary.
pub const MASK_L: u64 = 0x0000_7FFF;

/// `FastCDC` v2 strict mask: 18 one-bits spread over bits 16 to 47
/// (SPEC-FASTCDC §11.1).
pub const MASK_S_V2: u64 = 0x0000_AB55_AB55_0000;
/// `FastCDC` v2 loose mask: 14 one-bits spread over bits 16 to 47
/// (SPEC-FASTCDC §11.1).
pub const MASK_L_V2: u64 = 0x0000_552A_552A_0000;

/// The `chunk_size` value of a `ChunkedBlob` manifest cut by `FastCDC` v2
/// (SPEC-OBJECTS §7). `FastCDC` v1 manifests carry `0`.
pub const CHUNK_SIZE_FASTCDC_V2: u32 = 0x8000_0002;

/// A content-defined chunker that a `ChunkedBlob` manifest can name in its
/// `chunk_size` field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum Chunker {
    /// `FastCDC` v1, `chunk_size = 0`. A repository without a `chunker`
    /// file writes with it.
    #[default]
    FastCdcV1,
    /// `FastCDC` v2, `chunk_size = CHUNK_SIZE_FASTCDC_V2`. `kit init` makes
    /// new repositories write with it.
    FastCdcV2,
}

impl Chunker {
    /// The chunker's parameters.
    #[must_use]
    pub const fn cdc(self) -> FastCdc {
        match self {
            Self::FastCdcV1 => FastCdc::v1(),
            Self::FastCdcV2 => FastCdc::v2(),
        }
    }

    /// The `chunk_size` value that names this chunker in a manifest.
    #[must_use]
    pub const fn chunk_size(self) -> u32 {
        match self {
            Self::FastCdcV1 => 0,
            Self::FastCdcV2 => CHUNK_SIZE_FASTCDC_V2,
        }
    }

    /// The name of the chunker in a repository's `chunker` file, in the
    /// `kit-chunker` header of a git bridge commit and on the command line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FastCdcV1 => "fastcdc-v1",
            Self::FastCdcV2 => "fastcdc-v2",
        }
    }

    /// The chunker with this [`Chunker::name`]. Matching is exact.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::FastCdcV1, Self::FastCdcV2]
            .into_iter()
            .find(|chunker| chunker.name() == name)
    }

    /// The chunker named by the content of a repository's `chunker` file:
    /// exactly one [`Chunker::name`] and a newline.
    #[must_use]
    pub fn from_line(line: &[u8]) -> Option<Self> {
        let name = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
        Self::from_name(name)
    }

    /// Look up a supported chunker by its manifest marker. Returns `None`
    /// for fixed sizes and unknown profile IDs.
    #[must_use]
    pub const fn from_chunk_size(chunk_size: u32) -> Option<Self> {
        match Self::parse_chunk_size(chunk_size) {
            Ok(chunker) => chunker,
            Err(_) => None,
        }
    }

    /// Interpret a manifest marker, with `Ok(None)` for a fixed size.
    pub(crate) fn classify_chunk_size(chunk_size: u32) -> Result<Option<Self>, KitError> {
        Self::parse_chunk_size(chunk_size).map_err(KitError::UnknownChunkerProfile)
    }

    const fn parse_chunk_size(chunk_size: u32) -> Result<Option<Self>, u32> {
        match chunk_size {
            0 => Ok(Some(Self::FastCdcV1)),
            CHUNK_SIZE_FASTCDC_V2 => Ok(Some(Self::FastCdcV2)),
            0x8000_0000..=u32::MAX => Err(chunk_size),
            _ => Ok(None),
        }
    }
}

/// 256-entry gear table, derived once at first use from [`SEED`] via
/// splitmix64. Wrapping arithmetic throughout — see SPEC-FASTCDC §3 for
/// the exact derivation.
fn gear_table() -> &'static [u64; 256] {
    use std::sync::OnceLock;
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(build_gear_table)
}

fn build_gear_table() -> [u64; 256] {
    let mut state: u64 = SEED;
    let mut table = [0u64; 256];
    for entry in &mut table {
        // splitmix64 with the standard gamma. All ops are wrapping.
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        *entry = z;
    }
    table
}

/// One chunk's position in the source buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkBoundary {
    pub offset: usize,
    pub length: usize,
}

/// `FastCDC` chunker parameters. Construct with [`FastCdc::v1`] for the
/// frozen v1 constants or [`FastCdc::v2`] for the v2 masks;
/// [`FastCdc::custom`] exists mainly for tests and fuzz targets that
/// exercise the algorithm at smaller sizes.
#[derive(Debug, Clone, Copy)]
pub struct FastCdc {
    min_size: usize,
    avg_size: usize,
    max_size: usize,
    mask_s: u64,
    mask_l: u64,
}

impl FastCdc {
    /// Construct the v1 chunker (`16 KiB / 64 KiB / 256 KiB`,
    /// strict/loose `0x0001_FFFF` / `0x0000_7FFF`).
    #[must_use]
    pub const fn v1() -> Self {
        Self {
            min_size: MIN_SIZE,
            avg_size: AVG_SIZE,
            max_size: MAX_SIZE,
            mask_s: MASK_S,
            mask_l: MASK_L,
        }
    }

    /// Construct the v2 chunker: the v1 sizes and gear table with the
    /// spread masks [`MASK_S_V2`] and [`MASK_L_V2`].
    #[must_use]
    pub const fn v2() -> Self {
        Self {
            mask_s: MASK_S_V2,
            mask_l: MASK_L_V2,
            ..Self::v1()
        }
    }

    /// Construct a chunker with custom parameters. `avg_size` MUST be a
    /// power of two; the strict/loose masks are derived as
    /// `mask = (1 << log2(avg)) - 1; mask_s = mask | (mask << 1); mask_l = mask >> 1`.
    /// Tests and fuzz targets call it with constant inputs, so it panics on
    /// bad parameters rather than returning an error.
    ///
    /// # Panics
    ///
    /// Panics if `min < avg < max` is not strictly satisfied or `avg` is
    /// not a power of two.
    #[must_use]
    pub fn custom(min: usize, avg: usize, max: usize) -> Self {
        assert!(min < avg && avg < max, "FastCdc: require min<avg<max");
        assert!(avg.is_power_of_two(), "FastCdc: avg must be a power of 2");
        let bits = avg.trailing_zeros();
        let mask: u64 = (1u64 << bits) - 1;
        Self {
            min_size: min,
            avg_size: avg,
            max_size: max,
            mask_s: mask | (mask << 1),
            mask_l: mask >> 1,
        }
    }

    #[must_use]
    pub const fn min_size(&self) -> usize {
        self.min_size
    }
    #[must_use]
    pub const fn avg_size(&self) -> usize {
        self.avg_size
    }
    #[must_use]
    pub const fn max_size(&self) -> usize {
        self.max_size
    }

    /// Find the cut point in `data`. Returns the length of the first
    /// chunk. Semantics:
    ///
    /// * `data.len() <= min_size` → returns `data.len()` (no early cut).
    /// * `min_size < i <= avg_size` → strict mask, fewer boundaries.
    /// * `avg_size < i <= max_size` → loose mask, more boundaries.
    /// * Otherwise → forced cut at `min(max_size, data.len())`.
    #[must_use]
    pub fn cut(&self, data: &[u8]) -> usize {
        if data.len() <= self.min_size {
            return data.len();
        }
        let table = gear_table();
        let avg_end = self.avg_size.min(data.len());
        let (cut, hash) = scan(table, data, self.min_size, avg_end, 0, self.mask_s);
        if let Some(i) = cut {
            return i;
        }
        let max_end = self.max_size.min(data.len());
        scan(table, data, avg_end, max_end, hash, self.mask_l)
            .0
            .unwrap_or(max_end)
    }
}

/// Bytes [`scan`] rolls between two checks for a run of one byte value.
const RUN_CHECK: usize = 64;

/// Roll the gear hash over `data[i..end]` from `hash`. Returns the first
/// position whose hash has no bit of `mask` set, or `None` and the hash
/// after `end - 1`.
///
/// A run of one byte value `c` drives the hash to the fixed point
/// `-gear[c]`, because `(-g << 1) + g == -g` in wrapping arithmetic. Once
/// the hash after a byte `c` equals that fixed point, every following `c`
/// leaves it, and so the mask test, unchanged. The test has just failed,
/// so the scan jumps to the end of the run. The cut points are exactly
/// those of the byte-by-byte loop. A run is noticed at the next check,
/// at most [`RUN_CHECK`] bytes after the hash reaches the fixed point.
fn scan(
    table: &[u64; 256],
    data: &[u8],
    mut i: usize,
    end: usize,
    mut hash: u64,
    mask: u64,
) -> (Option<usize>, u64) {
    while i < end {
        let block_end = (i + RUN_CHECK).min(end);
        while i < block_end {
            hash = (hash << 1).wrapping_add(table[data[i] as usize]);
            if hash & mask == 0 {
                return (Some(i), hash);
            }
            i += 1;
        }
        let c = data[i - 1];
        if hash == table[c as usize].wrapping_neg() {
            i += run_len(&data[i..end], c);
        }
    }
    (None, hash)
}

/// Length of the prefix of `s` that is all `c`.
fn run_len(s: &[u8], c: u8) -> usize {
    let mut n = 0;
    for block in s.chunks_exact(32) {
        if !block.iter().all(|&b| b == c) {
            break;
        }
        n += 32;
    }
    n + s[n..].iter().position(|&b| b != c).unwrap_or(s.len() - n)
}

/// Iterator over chunk boundaries in a contiguous byte slice.
#[derive(Debug)]
pub struct ChunkIterator<'a> {
    cdc: FastCdc,
    data: &'a [u8],
    offset: usize,
}

impl<'a> ChunkIterator<'a> {
    #[must_use]
    pub fn new(cdc: FastCdc, data: &'a [u8]) -> Self {
        Self {
            cdc,
            data,
            offset: 0,
        }
    }
}

impl Iterator for ChunkIterator<'_> {
    type Item = ChunkBoundary;
    fn next(&mut self) -> Option<Self::Item> {
        if self.offset >= self.data.len() {
            return None;
        }
        let remaining = &self.data[self.offset..];
        let length = self.cdc.cut(remaining);
        assert!(length > 0, "a cut must make progress");
        let boundary = ChunkBoundary {
            offset: self.offset,
            length,
        };
        self.offset += length;
        Some(boundary)
    }
}

/// Bytes of input each worker thread cuts per round in [`FastCdc::cut_ends`].
/// A worker starts at an arbitrary offset inside the chain, so its first
/// cuts are usually wrong and are thrown away; the chain converges within
/// a chunk or two. At 2 MiB per worker that waste is a few percent of the
/// work. It also sets [`ChunkReader`]'s window: `threads * PARALLEL_SEGMENT`.
const PARALLEL_SEGMENT: usize = 2 * 1024 * 1024;

/// Upper bound on cutter threads. Caps [`ChunkReader`]'s window at
/// `MAX_CUT_THREADS * PARALLEL_SEGMENT` (16 MiB).
const MAX_CUT_THREADS: usize = 8;

/// Number of threads [`ChunkReader::new`] and [`FastCdc::chunk_ends`] cut
/// with: the available parallelism, capped at [`MAX_CUT_THREADS`]. Targets
/// without threads (wasm32) report no parallelism and get `1`.
fn cut_threads() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_CUT_THREADS)
}

impl FastCdc {
    /// Whether a cut started at `pos` in a `len`-byte buffer is final.
    /// [`FastCdc::cut`] reads at most `max_size` bytes, so the cut is final
    /// once `max_size` bytes are present or the input has ended.
    const fn cut_is_final(&self, len: usize, pos: usize, eof: bool) -> bool {
        pos < len && (eof || len - pos >= self.max_size)
    }

    /// Follow the cut chain from `from`, starting new cuts only below
    /// `stop`. Returns `from` followed by every chunk end.
    fn chain(&self, data: &[u8], from: usize, stop: usize, eof: bool) -> Vec<usize> {
        let mut ends = vec![from];
        let mut pos = from;
        while pos < stop && self.cut_is_final(data.len(), pos, eof) {
            let length = self.cut(&data[pos..]);
            assert!(length > 0, "a cut must make progress");
            pos += length;
            ends.push(pos);
        }
        ends
    }

    /// Chunk end offsets of `data`, with the chain starting at offset `0`,
    /// split across `threads` threads (`0` is treated as `1`). The result is identical to calling
    /// [`FastCdc::cut`] repeatedly from offset `0`.
    ///
    /// Each thread follows the chain from the start of its own segment.
    /// A single pass then walks the true chain. When a true cut lands on a
    /// position some thread also cut from, that thread's later cuts are
    /// the true cuts, because `cut` is a pure function of the bytes from
    /// that position. The pass computes the rest itself.
    ///
    /// Without `eof`, only final cuts are returned (see
    /// `FastCdc::cut_is_final`): the bytes after the last returned end
    /// belong to a chunk that may still grow.
    #[must_use]
    pub fn cut_ends(&self, data: &[u8], eof: bool, threads: usize) -> Vec<usize> {
        self.cut_ends_beside(data, eof, threads, || ()).0
    }

    /// [`FastCdc::cut_ends`], running `beside` on the calling thread while
    /// the worker threads cut. Without workers, `beside` runs first.
    fn cut_ends_beside<T>(
        &self,
        data: &[u8],
        eof: bool,
        threads: usize,
        beside: impl FnOnce() -> T,
    ) -> (Vec<usize>, T) {
        let segment = PARALLEL_SEGMENT.max(self.max_size);
        if threads <= 1 || data.len() < 2 * segment {
            let side = beside();
            let mut ends = self.chain(data, 0, data.len(), eof);
            ends.remove(0);
            return (ends, side);
        }
        let segment = data.len().div_ceil(threads).max(segment);
        let (specs, side) = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..data.len().div_ceil(segment))
                .map(|t| {
                    let from = t * segment;
                    let stop = (from + segment).min(data.len());
                    scope.spawn(move || self.chain(data, from, stop, eof))
                })
                .collect();
            let side = beside();
            let specs: Vec<Vec<usize>> = workers
                .into_iter()
                .map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                .collect();
            (specs, side)
        });
        let mut ends = Vec::new();
        let mut pos = 0;
        while self.cut_is_final(data.len(), pos, eof) {
            let spec = &specs[pos / segment];
            if let Ok(k) = spec.binary_search(&pos)
                && k + 1 < spec.len()
            {
                ends.extend_from_slice(&spec[k + 1..]);
                pos = spec[spec.len() - 1];
                continue;
            }
            let length = self.cut(&data[pos..]);
            assert!(length > 0, "a cut must make progress");
            pos += length;
            ends.push(pos);
        }
        (ends, side)
    }

    /// Chunk end offsets of all of `data`, cut on `cut_threads` threads.
    /// Identical to [`chunk_boundaries`] for the v1 chunker.
    #[must_use]
    pub fn chunk_ends(&self, data: &[u8]) -> Vec<usize> {
        self.cut_ends(data, true, cut_threads())
    }
}

/// Streaming variant of [`ChunkIterator`] that pulls from a [`Read`]
/// instead of requiring the whole input as an in-memory slice.
///
/// The reader holds two fixed buffers. While [`FastCdc::cut_ends`] cuts
/// the current window on `threads` threads, the calling thread reads the
/// next window's bytes from the source into the other buffer, so reading
/// overlaps cutting. A window starts with the previous window's uncut
/// tail, which is shorter than `max_size` because every cut that starts
/// `max_size` or more bytes before the end is final. Each buffer
/// reserves `max_size` bytes at the front for that tail. Memory is
/// bounded by the two buffers, independent of the total input length.
///
/// The output is byte-identical to [`ChunkIterator`] over the same bytes,
/// whatever the thread count and however the source splits its reads.
/// The `streaming_matches_in_memory_*` tests pin this.
///
/// Each buffer holds `max_size` plus `WINDOW_MULTIPLE * max_size` new
/// bytes (1.25 MiB for `FastCdc::v1()`) with one thread, or `max_size`
/// plus `threads * PARALLEL_SEGMENT` (at most 16.25 MiB) with more.
///
/// [`Read`]: std::io::Read
const WINDOW_MULTIPLE: usize = 4;

/// Buffers that a caller lends to the [`ChunkReader`] of each large file it
/// ingests, and that outlive the file. A reader's two windows are up to
/// 16.25 MiB each, and the chunks of a batch are up to a quarter MiB each.
/// A fresh set for every file is allocated on the thread that cuts that file.
/// The allocator keeps freed blocks in the arena of the thread that took them,
/// and gives a finished thread's arena to whichever thread starts next, so a
/// sequence of files leaves one retained arena per file.
#[derive(Default)]
pub struct ChunkBuffers {
    windows: std::sync::Mutex<Vec<Vec<u8>>>,
    chunks: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl std::fmt::Debug for ChunkBuffers {
    // The counts only: the buffers hold tens of MiB of file bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (windows, chunks) = self.spare();
        f.debug_struct("ChunkBuffers")
            .field("windows", &windows)
            .field("chunks", &chunks)
            .finish()
    }
}

impl ChunkBuffers {
    /// Windows kept: those of two readers running at once.
    const SPARE_WINDOWS: usize = 4;
    /// Chunk buffers kept: three batches of the streaming pipeline (one being
    /// cut, one handed over, one being hashed) of up to 64 chunks each.
    const SPARE_CHUNKS: usize = 3 * crate::worktree::STREAM_HASH_BATCH;

    /// An empty buffer of the size of one window, zeroed when fresh and
    /// holding whatever the last reader left otherwise: a reader writes before
    /// it reads.
    fn window(&self, len: usize) -> Vec<u8> {
        let mut spare = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(at) = spare.iter().position(|window| window.len() == len) {
            return spare.swap_remove(at);
        }
        // Windows of another size cannot serve a reader of this size, which
        // means the cutter thread count changed: let them go.
        spare.clear();
        drop(spare);
        vec![0u8; len]
    }

    /// How many windows and chunk buffers are kept.
    fn spare(&self) -> (usize, usize) {
        let windows = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let chunks = self
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        (windows, chunks)
    }

    /// [`Self::spare`] for tests of other modules.
    #[cfg(test)]
    pub(crate) fn spare_counts(&self) -> (usize, usize) {
        self.spare()
    }

    fn give_window(&self, window: Vec<u8>) {
        let mut spare = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if spare.len() < Self::SPARE_WINDOWS {
            spare.push(window);
        }
    }

    /// An empty buffer for one chunk, with the capacity of an earlier chunk
    /// when one was returned.
    #[must_use]
    pub fn chunk(&self) -> Vec<u8> {
        self.chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop()
            .unwrap_or_default()
    }

    /// Keep the buffers of `chunks` for later chunks, up to a bound; the rest
    /// are freed.
    pub fn give_chunks(&self, chunks: Vec<Vec<u8>>) {
        let mut spare = self
            .chunks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let room = Self::SPARE_CHUNKS.saturating_sub(spare.len());
        spare.extend(chunks.into_iter().take(room).map(|mut chunk| {
            chunk.clear();
            chunk
        }));
    }
}

#[derive(Debug)]
pub struct ChunkReader<R> {
    cdc: FastCdc,
    reader: R,
    threads: usize,
    /// The window being handed out: `cur[start..end]` is not yet consumed.
    cur: Vec<u8>,
    start: usize,
    end: usize,
    /// The next window's new bytes, at `next[max_size..max_size + next_len]`.
    next: Vec<u8>,
    next_len: usize,
    /// The source has returned EOF.
    eof: bool,
    /// The first window has been read.
    primed: bool,
    /// Chunk ends in `cur` not yet handed out, in order.
    ends: std::collections::VecDeque<usize>,
}

/// Read from `reader` into `buf` until it is full or the reader reports
/// EOF. `read` can return short of the requested length without
/// signalling EOF, so this loops until one of the two. Returns the byte
/// count and whether EOF was reached.
fn read_full(reader: &mut impl std::io::Read, buf: &mut [u8]) -> std::io::Result<(usize, bool)> {
    let mut n = 0;
    while n < buf.len() {
        match reader.read(&mut buf[n..])? {
            0 => return Ok((n, true)),
            k => n += k,
        }
    }
    Ok((n, false))
}

impl<R: std::io::Read> ChunkReader<R> {
    /// Reader that cuts on `cut_threads` threads.
    #[must_use]
    pub fn new(cdc: FastCdc, reader: R) -> Self {
        Self::with_threads(cdc, reader, cut_threads())
    }

    /// Reader that cuts on exactly `threads` threads (`0` is treated as `1`).
    #[must_use]
    pub fn with_threads(cdc: FastCdc, reader: R, threads: usize) -> Self {
        let threads = threads.clamp(1, MAX_CUT_THREADS);
        let len = Self::window_len(&cdc, threads);
        Self::with_windows(cdc, reader, threads, vec![0u8; len], vec![0u8; len])
    }

    /// [`Self::new`], taking the windows from `buffers`. [`Self::recycle`]
    /// gives them back.
    #[must_use]
    pub fn with_buffers(cdc: FastCdc, reader: R, buffers: &ChunkBuffers) -> Self {
        let threads = cut_threads();
        let len = Self::window_len(&cdc, threads);
        Self::with_windows(
            cdc,
            reader,
            threads,
            buffers.window(len),
            buffers.window(len),
        )
    }

    /// Give the windows of this reader to `buffers` for the next reader.
    pub fn recycle(self, buffers: &ChunkBuffers) {
        buffers.give_window(self.cur);
        buffers.give_window(self.next);
    }

    /// The length of each of the two windows for `threads` cutter threads.
    fn window_len(cdc: &FastCdc, threads: usize) -> usize {
        let fresh = if threads == 1 {
            cdc.max_size() * WINDOW_MULTIPLE
        } else {
            (threads * PARALLEL_SEGMENT).max(cdc.max_size() * WINDOW_MULTIPLE)
        };
        cdc.max_size() + fresh
    }

    fn with_windows(cdc: FastCdc, reader: R, threads: usize, cur: Vec<u8>, next: Vec<u8>) -> Self {
        Self {
            cdc,
            reader,
            threads,
            cur,
            start: 0,
            end: 0,
            next,
            next_len: 0,
            eof: false,
            primed: false,
            ends: std::collections::VecDeque::new(),
        }
    }

    /// Start a new window: the uncut tail of `cur` followed by the bytes
    /// read ahead into `next`. Cut it while reading the window after it.
    fn refill(&mut self) -> std::io::Result<()> {
        debug_assert!(self.ends.is_empty());
        let max = self.cdc.max_size();
        if !self.primed {
            let (n, eof) = read_full(&mut self.reader, &mut self.next[max..])?;
            self.next_len = n;
            self.eof = eof;
            self.primed = true;
        }
        let tail = self.end - self.start;
        debug_assert!(tail < max || (tail == 0 && max == 0));
        self.next[max - tail..max].copy_from_slice(&self.cur[self.start..self.end]);
        std::mem::swap(&mut self.cur, &mut self.next);
        self.start = max - tail;
        self.end = max + self.next_len;
        self.next_len = 0;

        let final_window = self.eof;
        let (cdc, threads) = (self.cdc, self.threads);
        let window = &self.cur[self.start..self.end];
        let (ends, read) = if final_window {
            (cdc.cut_ends(window, true, threads), Ok((0, true)))
        } else {
            let (reader, next) = (&mut self.reader, &mut self.next[max..]);
            cdc.cut_ends_beside(window, false, threads, || read_full(reader, next))
        };
        let (n, eof) = read?;
        self.next_len = n;
        self.eof = eof;
        let start = self.start;
        self.ends.extend(ends.into_iter().map(|e| start + e));
        Ok(())
    }

    /// Read the next chunk as a borrow into the internal window, or
    /// `None` at end of input. The returned slice is only valid until the
    /// next call — [`next_chunk`](Self::next_chunk) copies it out for
    /// callers that need an owned `Vec`.
    ///
    /// # Errors
    /// Propagates the underlying reader's I/O errors.
    pub fn next_chunk_ref(&mut self) -> std::io::Result<Option<&[u8]>> {
        while self.ends.is_empty() {
            if self.start == self.end && self.eof && self.next_len == 0 && self.primed {
                return Ok(None);
            }
            self.refill()?;
        }
        let Some(end) = self.ends.pop_front() else {
            return Ok(None);
        };
        let chunk_start = self.start;
        self.start = end;
        Ok(Some(&self.cur[chunk_start..end]))
    }

    /// Read and return the next chunk's owned bytes, or `None` at end of
    /// input. Mirrors `Iterator` exhaustion semantics but is fallible
    /// because filling the window can fail.
    ///
    /// # Errors
    /// Propagates the underlying reader's I/O errors.
    pub fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.next_chunk_ref()?.map(<[u8]>::to_vec))
    }
}

/// Convenience: collect all chunk *end* offsets from `data` using the
/// frozen v1 chunker. The returned vector starts with the length of the
/// first chunk and ends with `data.len()`. An empty input yields an
/// empty vector. Used by goldens to pin boundaries deterministically
/// without exposing the `ChunkBoundary` struct in serialised form.
///
/// # Panics
///
/// Panics if a cut makes no progress, which the chunker never does.
#[must_use]
pub fn chunk_boundaries(data: &[u8]) -> Vec<usize> {
    let cdc = FastCdc::v1();
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let len = cdc.cut(&data[offset..]);
        assert!(len > 0, "a cut must make progress");
        offset += len;
        out.push(offset);
    }
    out
}

/// Hash the entire 256-entry gear table as little-endian `u64` bytes
/// (2 048 bytes total) with BLAKE3. Useful as a cheap "did we get the
/// seed right" check — see SPEC-FASTCDC §8 vector 1.
#[must_use]
pub fn gear_table_digest() -> [u8; 32] {
    let table = gear_table();
    let mut bytes = [0u8; 256 * 8];
    for (i, v) in table.iter().enumerate() {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    crate::hash::hash(&bytes)
}

// =========================================================================
// Tests
// =========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64* PRNG for test-data generation. We avoid
    /// `rand` here to keep test inputs explicit and reproducible
    /// without committing to a specific `rand` version.
    struct Prng(u64);
    impl Prng {
        fn new(seed: u64) -> Self {
            Self(seed.max(1))
        }
        fn next_u64(&mut self) -> u64 {
            // splitmix64 (same primitive used to derive the gear table —
            // a different seed gives an unrelated stream).
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn fill(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                let n = chunk.len();
                chunk.copy_from_slice(&bytes[..n]);
            }
        }
    }

    #[test]
    fn gear_table_is_unique_and_nonzero() {
        let table = gear_table();
        let mut seen = std::collections::HashSet::new();
        for &v in table {
            assert_ne!(v, 0, "gear table entry is zero");
            assert!(seen.insert(v), "duplicate gear table entry");
        }
        assert_eq!(seen.len(), 256);
    }

    #[test]
    fn min_max_size_constraints() {
        let cdc = FastCdc::v1();
        let mut data = vec![0u8; 512 * 1024];
        Prng::new(0xCAFE_BABE).fill(&mut data);

        let mut total = 0usize;
        let mut count = 0usize;
        for b in ChunkIterator::new(cdc, &data).take(data.len() + 1) {
            assert!(b.length <= MAX_SIZE);
            // Only the final chunk is allowed to be smaller than min.
            if b.offset + b.length < data.len() {
                assert!(b.length >= MIN_SIZE, "chunk under MIN_SIZE: {}", b.length);
            }
            total += b.length;
            count += 1;
        }
        assert_eq!(total, data.len());
        assert!(count > 1);
    }

    #[test]
    fn small_input_is_single_chunk() {
        let cdc = FastCdc::v1();
        let small = b"hello, this is a tiny file";
        assert_eq!(cdc.cut(small), small.len());
        let boundaries: Vec<_> = ChunkIterator::new(cdc, small)
            .take(small.len() + 1)
            .collect();
        assert_eq!(boundaries.len(), 1);
        assert_eq!(boundaries[0].offset, 0);
        assert_eq!(boundaries[0].length, small.len());
    }

    #[test]
    fn empty_input_iterator_is_empty() {
        let cdc = FastCdc::v1();
        assert_eq!(cdc.cut(b""), 0);
        let none: Vec<_> = ChunkIterator::new(cdc, b"").take((b"").len() + 1).collect();
        assert!(none.is_empty());
    }

    #[test]
    fn cut_at_exactly_min_size_returns_full() {
        let cdc = FastCdc::custom(1024, 4096, 16384);
        let mut data = vec![0u8; 1024];
        Prng::new(99).fill(&mut data);
        assert_eq!(cdc.cut(&data), data.len());
    }

    #[test]
    fn cut_forces_boundary_at_max_size() {
        // All-zero buffer, gear hash never trips a natural cut → forced
        // cut at max_size.
        let cdc = FastCdc::custom(4, 8, 16);
        let data = [0u8; 64];
        let len = cdc.cut(&data);
        assert!(len <= 16, "cut returned {len} > max=16");
    }

    #[test]
    fn boundary_stability_single_byte_insert() {
        // Insert one byte at offset 32 KiB; expect <=3 chunks differ.
        let cdc = FastCdc::v1();
        let mut original = vec![0u8; 64 * 1024];
        Prng::new(0xBEEF).fill(&mut original);
        let insert_point = 32 * 1024;
        let mut modified = Vec::with_capacity(original.len() + 1);
        modified.extend_from_slice(&original[..insert_point]);
        modified.push(0xFF);
        modified.extend_from_slice(&original[insert_point..]);

        let orig_chunks: Vec<_> = ChunkIterator::new(cdc, &original)
            .take(original.len() + 1)
            .collect();
        let mod_chunks: Vec<_> = ChunkIterator::new(cdc, &modified)
            .take(modified.len() + 1)
            .collect();

        let max_chunks = orig_chunks.len().max(mod_chunks.len());
        let mut differing = 0usize;
        for i in 0..max_chunks {
            match (orig_chunks.get(i), mod_chunks.get(i)) {
                (Some(o), Some(m)) => {
                    let os = &original[o.offset..o.offset + o.length];
                    let ms = &modified[m.offset..m.offset + m.length];
                    if os != ms {
                        differing += 1;
                    }
                }
                _ => differing += 1,
            }
        }
        assert!(
            differing <= 3,
            "expected <=3 differing chunks, got {differing}"
        );
    }

    #[test]
    fn different_avg_size_yields_different_boundaries() {
        let mut data = vec![0u8; 100 * 1024];
        Prng::new(0xABCD).fill(&mut data);
        let small = FastCdc::custom(8 * 1024, 32 * 1024, 128 * 1024);
        let large = FastCdc::v1();

        let s: Vec<_> = ChunkIterator::new(small, &data)
            .take(data.len() + 1)
            .map(|b| b.offset + b.length)
            .collect();
        let l: Vec<_> = ChunkIterator::new(large, &data)
            .take(data.len() + 1)
            .map(|b| b.offset + b.length)
            .collect();
        assert!(
            s != l,
            "expected different boundaries for different avg_size"
        );
    }

    #[test]
    fn chunk_boundaries_helper_matches_iterator() {
        let mut data = vec![0u8; 200 * 1024];
        Prng::new(0xFEED_FACE).fill(&mut data);
        let from_helper = chunk_boundaries(&data);
        let from_iter: Vec<usize> = ChunkIterator::new(FastCdc::v1(), &data)
            .take(data.len() + 1)
            .map(|b| b.offset + b.length)
            .collect();
        assert_eq!(from_helper, from_iter);
    }

    #[test]
    fn streaming_matches_in_memory_iterator() {
        let mut data = vec![0u8; 500 * 1024];
        Prng::new(0x5713_EA31).fill(&mut data);

        let in_memory: Vec<Vec<u8>> = ChunkIterator::new(FastCdc::v1(), &data)
            .take(data.len() + 1)
            .map(|b| data[b.offset..b.offset + b.length].to_vec())
            .collect();

        let mut reader = ChunkReader::new(FastCdc::v1(), std::io::Cursor::new(&data));
        let mut streamed = Vec::new();
        while let Some(chunk) = reader.next_chunk().unwrap() {
            streamed.push(chunk);
        }

        assert_eq!(in_memory, streamed);
    }

    /// Drain a reader through `next_chunk` (owned) or `next_chunk_ref`.
    fn drain<R: std::io::Read>(mut reader: ChunkReader<R>, owned: bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if owned {
            while let Some(chunk) = reader.next_chunk().unwrap() {
                out.push(chunk);
            }
        } else {
            while let Some(chunk) = reader.next_chunk_ref().unwrap() {
                out.push(chunk.to_vec());
            }
        }
        out
    }

    #[test]
    fn readers_that_share_buffers_cut_like_fresh_readers() {
        // Each later reader starts in the windows of the one before, whose
        // bytes lie past the end of its shorter input and must never show.
        let buffers = ChunkBuffers::default();
        let mut first = vec![0u8; 21 * 1024 * 1024 + 5];
        Prng::new(0xB0F1).fill(&mut first);
        let mut second = vec![0u8; 3 * 1024 * 1024 + 777];
        Prng::new(0xB0F2).fill(&mut second);

        let empty = Vec::new();
        for data in [&first, &second, &empty, &first] {
            let fresh = drain(
                ChunkReader::new(FastCdc::v1(), std::io::Cursor::new(data)),
                true,
            );
            let mut reader =
                ChunkReader::with_buffers(FastCdc::v1(), std::io::Cursor::new(data), &buffers);
            assert!(buffers.windows.lock().unwrap().is_empty());
            let mut shared = Vec::new();
            while let Some(chunk) = reader.next_chunk_ref().unwrap() {
                let mut owned = buffers.chunk();
                assert!(owned.is_empty());
                owned.extend_from_slice(chunk);
                shared.push(owned);
            }
            reader.recycle(&buffers);
            assert_eq!(fresh, shared);
            assert_eq!(buffers.windows.lock().unwrap().len(), 2);
            buffers.give_chunks(shared);
        }
    }

    #[test]
    fn buffers_keep_a_bounded_number_of_windows_and_chunks() {
        let buffers = ChunkBuffers::default();
        for _ in 0..(2 * ChunkBuffers::SPARE_WINDOWS) {
            buffers.give_window(vec![0; 16]);
        }
        assert_eq!(
            buffers.windows.lock().unwrap().len(),
            ChunkBuffers::SPARE_WINDOWS
        );
        assert_eq!(buffers.window(16).len(), 16);
        assert_eq!(buffers.spare().0, ChunkBuffers::SPARE_WINDOWS - 1);
        // Windows of another size are no use to a reader of this size, so they
        // are let go and the reader gets a fresh one.
        assert_eq!(buffers.window(32).len(), 32);
        assert_eq!(buffers.spare().0, 0);

        buffers.give_chunks(vec![vec![7; 100]; 2 * ChunkBuffers::SPARE_CHUNKS]);
        assert_eq!(
            buffers.chunks.lock().unwrap().len(),
            ChunkBuffers::SPARE_CHUNKS
        );
        let chunk = buffers.chunk();
        assert!(chunk.is_empty() && chunk.capacity() >= 100);
        assert_eq!(ChunkBuffers::SPARE_CHUNKS, 192);
        assert_eq!(
            format!("{buffers:?}"),
            "ChunkBuffers { windows: 0, chunks: 191 }"
        );
    }

    #[test]
    fn streaming_matches_in_memory_iterator_across_multiple_refills() {
        // Push enough input through that every thread count refills its
        // window several times, so the tail carried across refills is
        // exercised, and check both the owned and the borrowed paths.
        // `Cursor` fills a whole window in one `read`.
        let mut data = vec![0u8; 13 * 1024 * 1024 + 12_345];
        Prng::new(0xC0FF_EE01).fill(&mut data);

        let in_memory: Vec<Vec<u8>> = ChunkIterator::new(FastCdc::v1(), &data)
            .take(data.len() + 1)
            .map(|b| data[b.offset..b.offset + b.length].to_vec())
            .collect();
        assert!(in_memory.len() > 100, "got {} chunks", in_memory.len());

        for threads in [1, 2, 3] {
            for owned in [true, false] {
                let reader =
                    ChunkReader::with_threads(FastCdc::v1(), std::io::Cursor::new(&data), threads);
                assert_eq!(
                    in_memory,
                    drain(reader, owned),
                    "threads {threads}, owned {owned}: diverged from ChunkIterator"
                );
            }
        }
    }

    #[test]
    fn streaming_empty_input_yields_no_chunks() {
        let mut reader = ChunkReader::new(FastCdc::v1(), std::io::Cursor::new(&[] as &[u8]));
        assert!(reader.next_chunk().unwrap().is_none());
    }

    #[test]
    fn streaming_small_input_is_single_chunk() {
        let small = b"hello, this is a tiny file";
        let mut reader = ChunkReader::new(FastCdc::v1(), std::io::Cursor::new(&small[..]));
        let chunk = reader.next_chunk().unwrap().expect("one chunk");
        assert_eq!(chunk, small);
        assert!(reader.next_chunk().unwrap().is_none());
    }

    /// A reader that only ever yields a handful of bytes per `read` call,
    /// to exercise `ChunkReader::fill`'s short-read loop (a real `File`
    /// on a slow filesystem or a network stream behaves this way).
    struct StingyReader<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl std::io::Read for StingyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = (self.data.len() - self.pos).min(buf.len()).min(7);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn streaming_reader_buffer_stays_bounded_regardless_of_input_size() {
        // Ingest memory must not scale with file size: the two buffers are
        // fixed allocations, set by the chunker's parameters and the thread
        // count, that never grow or reallocate.
        let mut data = vec![0u8; 20 * 1024 * 1024];
        Prng::new(0x8000_0008).fill(&mut data);
        for (threads, fresh) in [
            (1, WINDOW_MULTIPLE * MAX_SIZE),
            (4, 4 * PARALLEL_SEGMENT),
            (64, MAX_CUT_THREADS * PARALLEL_SEGMENT),
        ] {
            let window = MAX_SIZE + fresh;
            let mut reader =
                ChunkReader::with_threads(FastCdc::v1(), std::io::Cursor::new(&data), threads);
            let mut chunk_count = 0usize;
            while let Some(_chunk) = reader.next_chunk().unwrap() {
                assert_eq!(reader.cur.len(), window, "threads {threads}");
                assert_eq!(reader.next.len(), window, "threads {threads}");
                assert!(reader.end - reader.start <= window, "threads {threads}");
                chunk_count += 1;
            }
            assert!(
                chunk_count > 1,
                "threads {threads}: expected multiple chunks"
            );
        }
    }

    #[test]
    fn reader_window_size_follows_threads_and_max_size() {
        // One thread reads `WINDOW_MULTIPLE * max_size` new bytes per
        // window. More threads read 2 MiB per thread, capped at 16 MiB,
        // but never less than the one-thread window.
        const MIB: usize = 1024 * 1024;
        let large = FastCdc::custom(MIB, 2 * MIB, 4 * MIB);
        for (cdc, threads, fresh) in [
            (FastCdc::v1(), 0, MIB),
            (FastCdc::v1(), 1, MIB),
            (FastCdc::v1(), 4, 8 * MIB),
            (FastCdc::v1(), 64, 16 * MIB),
            (large, 1, 16 * MIB),
            (large, 2, 16 * MIB),
        ] {
            let reader = ChunkReader::with_threads(cdc, std::io::empty(), threads);
            let want = cdc.max_size() + fresh;
            assert_eq!(reader.cur.len(), want, "threads {threads}");
            assert_eq!(reader.next.len(), want, "threads {threads}");
        }
    }

    #[test]
    fn new_reader_cuts_on_available_parallelism() {
        let want = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_CUT_THREADS);
        let reader = ChunkReader::new(FastCdc::v1(), std::io::empty());
        assert_eq!(reader.threads, want);
    }

    #[test]
    fn streaming_matches_in_memory_when_input_fills_whole_windows() {
        // The read that follows the last full window returns no bytes.
        // The uncut tail of that window must still come out as chunks.
        const MIB: usize = 1024 * 1024;
        for (threads, fresh) in [(1, MIB), (2, 4 * MIB)] {
            for windows in [1, 2] {
                let mut data = vec![0u8; windows * fresh];
                Prng::new(0x00E0_F111).fill(&mut data);
                let in_memory: Vec<Vec<u8>> = ChunkIterator::new(FastCdc::v1(), &data)
                    .take(data.len() + 1)
                    .map(|b| data[b.offset..b.offset + b.length].to_vec())
                    .collect();
                let reader =
                    ChunkReader::with_threads(FastCdc::v1(), std::io::Cursor::new(&data), threads);
                assert_eq!(
                    in_memory,
                    drain(reader, false),
                    "threads {threads}, windows {windows}"
                );
            }
        }
    }

    #[test]
    fn streaming_matches_in_memory_iterator_under_short_reads() {
        let mut data = vec![0u8; 300 * 1024];
        Prng::new(0x5713_EA32).fill(&mut data);

        let in_memory: Vec<Vec<u8>> = ChunkIterator::new(FastCdc::v1(), &data)
            .take(data.len() + 1)
            .map(|b| data[b.offset..b.offset + b.length].to_vec())
            .collect();

        let reader = ChunkReader::with_threads(
            FastCdc::v1(),
            StingyReader {
                data: &data,
                pos: 0,
            },
            1,
        );
        assert_eq!(in_memory, drain(reader, true));
    }

    #[test]
    fn parallel_streaming_matches_in_memory_iterator_under_short_reads() {
        // Large enough that two threads take the parallel path.
        let mut data = vec![0u8; 5 * 1024 * 1024];
        Prng::new(0x5713_EA33).fill(&mut data);
        let in_memory: Vec<Vec<u8>> = ChunkIterator::new(FastCdc::v1(), &data)
            .take(data.len() + 1)
            .map(|b| data[b.offset..b.offset + b.length].to_vec())
            .collect();
        let reader = ChunkReader::with_threads(
            FastCdc::v1(),
            StingyReader {
                data: &data,
                pos: 0,
            },
            2,
        );
        assert_eq!(in_memory, drain(reader, false));
    }

    /// Sequential chunk ends of `data` from offset `0`.
    fn sequential_ends(cdc: &FastCdc, data: &[u8]) -> Vec<usize> {
        ChunkIterator::new(*cdc, data)
            .take(data.len() + 1)
            .map(|b| b.offset + b.length)
            .collect()
    }

    /// `run_len` counts the leading bytes equal to `c`, whatever the run
    /// length relative to its 32-byte blocks.
    #[test]
    fn run_len_counts_the_leading_run() {
        assert_eq!(run_len(&[], 7), 0);
        assert_eq!(run_len(&[8, 7, 7], 7), 0);
        for len in [1, 31, 32, 33, 63, 64, 65, 100] {
            let all = vec![7u8; len];
            assert_eq!(run_len(&all, 7), len, "all {len}");
            for stop in [0, 1, len / 2, len.saturating_sub(1)] {
                if stop >= len {
                    continue;
                }
                let mut broken = all.clone();
                broken[stop] = 9;
                assert_eq!(run_len(&broken, 7), stop, "len {len} broken at {stop}");
            }
        }
    }

    #[test]
    fn cut_ends_matches_sequential_for_every_thread_count() {
        // Pseudo-random bytes, a long zero run (forced max-size cuts that
        // line up with segment starts), and an odd total length.
        let mut data = vec![0u8; 9 * 1024 * 1024 + 777];
        Prng::new(0x009A_11E1).fill(&mut data);
        data[3 * 1024 * 1024..4 * 1024 * 1024 + 99].fill(0);
        for cdc in [FastCdc::v1(), FastCdc::v2(), FastCdc::custom(64, 256, 1024)] {
            let expected = sequential_ends(&cdc, &data);
            for threads in 0..=MAX_CUT_THREADS + 1 {
                assert_eq!(
                    cdc.cut_ends(&data, true, threads),
                    expected,
                    "threads {threads}, max {}",
                    cdc.max_size()
                );
            }
        }
        assert_eq!(
            FastCdc::v1().chunk_ends(&data),
            sequential_ends(&FastCdc::v1(), &data)
        );
    }

    #[test]
    fn cut_ends_without_eof_returns_only_final_cuts() {
        // Without EOF, `cut_ends` returns a prefix of the full chain, and
        // every chunk it returns started at least `max_size` bytes before
        // the end of the buffer.
        let mut data = vec![0u8; 7 * 1024 * 1024];
        Prng::new(0x000F_1AA1).fill(&mut data);
        let cdc = FastCdc::v1();
        let full = sequential_ends(&cdc, &data);
        for len in [
            0,
            1000,
            MAX_SIZE,
            MAX_SIZE + 1,
            5 * 1024 * 1024 + 3,
            data.len(),
        ] {
            for threads in [1, 2, 4] {
                let ends = cdc.cut_ends(&data[..len], false, threads);
                assert_eq!(ends[..], full[..ends.len()], "len {len}, threads {threads}");
                let last_start = ends.len().checked_sub(2).map_or(0, |i| ends[i]);
                if !ends.is_empty() {
                    assert!(len - last_start >= MAX_SIZE, "len {len}, threads {threads}");
                }
            }
        }
    }

    /// The cut loop of SPEC-FASTCDC §5, byte by byte, with no run skip.
    fn cut_reference(cdc: &FastCdc, data: &[u8]) -> usize {
        if data.len() <= cdc.min_size {
            return data.len();
        }
        let table = gear_table();
        let mut hash: u64 = 0;
        let avg_end = cdc.avg_size.min(data.len());
        let max_end = cdc.max_size.min(data.len());
        for (i, &b) in data.iter().enumerate().take(max_end).skip(cdc.min_size) {
            hash = (hash << 1).wrapping_add(table[b as usize]);
            let mask = if i < avg_end { cdc.mask_s } else { cdc.mask_l };
            if hash & mask == 0 {
                return i;
            }
        }
        max_end
    }

    fn reference_ends(cdc: &FastCdc, data: &[u8]) -> Vec<usize> {
        let mut ends = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            pos += cut_reference(cdc, &data[pos..]);
            ends.push(pos);
        }
        ends
    }

    /// Runs of one byte value, alternating with pseudo-random stretches.
    /// `scale` bounds each piece's length.
    fn runs(seed: u64, len: usize, scale: u64, zeros: bool) -> Vec<u8> {
        let mut rng = Prng::new(seed);
        let mut data = Vec::with_capacity(len);
        while data.len() < len {
            let z = rng.next_u64();
            let piece = usize::try_from((z >> 8) % scale).unwrap() + 1;
            if z & 1 == 0 {
                let byte = if zeros { 0 } else { z.to_le_bytes()[5] };
                data.resize(data.len() + piece, byte);
            } else {
                let start = data.len();
                data.resize(start + piece, 0);
                rng.fill(&mut data[start..]);
            }
        }
        data.truncate(len);
        data
    }

    #[test]
    fn run_skip_matches_byte_by_byte_cut() {
        // Runs short and long, of zero and other bytes, crossing the
        // strict/loose switch and the forced cut, for the v1 sizes and a
        // tiny chunker whose sizes are near `RUN_CHECK`.
        let tiny = FastCdc::custom(16, 64, 256);
        for (case, scale) in [10u64, 100, 1000, 70_000, 300_000].into_iter().enumerate() {
            for zeros in [true, false] {
                let data = runs(0x5EED + case as u64, 3 * 1024 * 1024 + case, scale, zeros);
                for cdc in [
                    FastCdc::v1(),
                    FastCdc::v2(),
                    tiny,
                    FastCdc::custom(64, 256, 1024),
                ] {
                    assert_eq!(
                        sequential_ends(&cdc, &data),
                        reference_ends(&cdc, &data),
                        "scale {scale}, zeros {zeros}, max {}",
                        cdc.max_size()
                    );
                }
            }
        }
        // A run that covers the whole strict region and ends inside the
        // loose one, and a run that covers everything.
        let mut data = vec![0u8; MAX_SIZE * 3];
        Prng::new(3).fill(&mut data[AVG_SIZE + 77..]);
        assert_eq!(
            sequential_ends(&FastCdc::v1(), &data),
            reference_ends(&FastCdc::v1(), &data)
        );
        let data = vec![0xA5u8; MAX_SIZE * 3 + 5];
        assert_eq!(
            sequential_ends(&FastCdc::v1(), &data),
            reference_ends(&FastCdc::v1(), &data)
        );
    }

    /// SPEC-FASTCDC §11.1: `n` one-bits at bit positions
    /// `16 + floor((2k + 1) * 32 / (2n))` for `k` in `0..n`.
    fn spread_mask(n: u64) -> u64 {
        (0..n).fold(0, |m, k| m | 1 << (16 + (2 * k + 1) * 32 / (2 * n)))
    }

    #[test]
    fn v2_masks_follow_the_spread_derivation() {
        let bits = u64::from(AVG_SIZE.trailing_zeros());
        assert_eq!(MASK_S_V2, spread_mask(bits + 2));
        assert_eq!(MASK_L_V2, spread_mask(bits - 2));
        assert_eq!(MASK_S_V2.count_ones(), 18);
        assert_eq!(MASK_L_V2.count_ones(), 14);
        let v2 = FastCdc::v2();
        assert_eq!(
            (v2.min_size(), v2.avg_size(), v2.max_size()),
            (MIN_SIZE, AVG_SIZE, MAX_SIZE)
        );
    }

    #[test]
    fn chunker_ids_round_trip_and_v1_keeps_zero() {
        for chunker in [Chunker::FastCdcV1, Chunker::FastCdcV2] {
            assert_eq!(
                Chunker::from_chunk_size(chunker.chunk_size()),
                Some(chunker)
            );
        }
        assert_eq!(Chunker::FastCdcV1.chunk_size(), 0);
        assert_eq!(Chunker::FastCdcV2.chunk_size(), CHUNK_SIZE_FASTCDC_V2);
        assert_eq!(Chunker::from_chunk_size(65_536), None);
        assert_eq!(Chunker::from_chunk_size(0x8000_0000), None);
        let mut data = vec![0u8; 2 * 1024 * 1024];
        Prng::new(0x0002_C0DE).fill(&mut data);
        assert_ne!(
            sequential_ends(&FastCdc::v1(), &data),
            sequential_ends(&FastCdc::v2(), &data)
        );
        assert_eq!(
            sequential_ends(&Chunker::FastCdcV2.cdc(), &data),
            sequential_ends(&FastCdc::v2(), &data)
        );
    }

    /// Pinned v1 gear-table digest, harvested once from the splitmix64
    /// derivation seeded with "KITFCDC". v1 and v2 share the table, so drift
    /// moves the chunk boundaries of both.
    const EXPECTED_GEAR_DIGEST_HEX: &str =
        "2c8b776fb264316106cef8f45ebd30bf6c2cb7a704c095ce9adc4b4b84ab75ff";

    #[test]
    fn gear_table_digest_is_stable() {
        // SPEC-FASTCDC §8 vector 1: any change to the seed or splitmix
        // derivation moves this digest. CI flags drift loud and early.
        let hex = crate::hash::to_hex(&gear_table_digest());
        assert_eq!(
            hex, EXPECTED_GEAR_DIGEST_HEX,
            "gear table digest changed; refuse to drift silently"
        );
    }

    // -- Property tests -------------------------------------------------
    //
    // Determinism + cap invariants exercised against arbitrary inputs
    // via `proptest`. The example tests above cover specific PRNG seeds;
    // the properties below catch the boundary cases the examples miss
    // (very-short data, repeating patterns, etc.).
    proptest::proptest! {
        /// FastCDC is deterministic: two passes over the same bytes
        /// produce the same chunk boundaries. This is the core SPEC-
        /// FASTCDC §2 contract that makes `chunked_blob` content-
        /// addressable.
        #[test]
        fn proptest_determinism(data in proptest::collection::vec(proptest::num::u8::ANY, 0..256 * 1024)) {
            let cdc = FastCdc::v1();
            let pass1: Vec<_> = ChunkIterator::new(cdc, &data).take(data.len() + 1).collect();
            let pass2: Vec<_> = ChunkIterator::new(cdc, &data).take(data.len() + 1).collect();
            proptest::prop_assert_eq!(pass1, pass2);
        }

        /// Boundaries cover the input exactly: sum of lengths equals
        /// input length; offsets are non-overlapping and monotonic.
        #[test]
        fn proptest_boundaries_partition_input(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..256 * 1024),
        ) {
            let cdc = FastCdc::v1();
            let boundaries: Vec<_> = ChunkIterator::new(cdc, &data).take(data.len() + 1).collect();
            let mut expected_offset = 0usize;
            for b in &boundaries {
                proptest::prop_assert_eq!(b.offset, expected_offset);
                expected_offset += b.length;
            }
            proptest::prop_assert_eq!(expected_offset, data.len());
        }

        /// `ChunkReader` (streaming) produces byte-identical chunks to
        /// `ChunkIterator` (in-memory) for arbitrary input — the
        /// correctness contract that streaming ingest depends on:
        /// content addressing must not change based on how a file was
        /// read.
        #[test]
        fn proptest_streaming_matches_in_memory(
            data in proptest::collection::vec(proptest::num::u8::ANY, 0..256 * 1024),
        ) {
            let cdc = FastCdc::v1();
            let in_memory: Vec<Vec<u8>> = ChunkIterator::new(cdc, &data).take(data.len() + 1)
                .map(|b| data[b.offset..b.offset + b.length].to_vec())
                .collect();

            let mut reader = ChunkReader::new(cdc, std::io::Cursor::new(&data));
            let mut streamed = Vec::new();
            while let Some(chunk) = reader.next_chunk().unwrap() {
                streamed.push(chunk);
            }
            proptest::prop_assert_eq!(in_memory, streamed);
        }

        /// The run skip never moves a cut: arbitrary runs and random
        /// stretches cut the same as the byte-by-byte loop.
        #[test]
        fn proptest_run_skip_matches_reference(
            pieces in proptest::collection::vec((proptest::num::u8::ANY, 1usize..4096, proptest::bool::ANY), 1..64),
            seed in proptest::num::u64::ANY,
        ) {
            let mut data = Vec::new();
            let mut rng = Prng::new(seed);
            for (byte, len, run) in pieces {
                let start = data.len();
                data.resize(start + len, byte);
                if !run {
                    rng.fill(&mut data[start..]);
                }
            }
            for cdc in [FastCdc::custom(16, 64, 256), FastCdc::custom(1024, 4096, 16384)] {
                proptest::prop_assert_eq!(sequential_ends(&cdc, &data), reference_ends(&cdc, &data));
            }
        }
    }
}
