//! What a session upload contains, decided before the sandbox can read it.
//!
//! The Brotli decoder bundled in the kernel image's `pyarrow` and `duckdb` wheels has an
//! out-of-bounds write (CVE-2026-111497) and no fixed wheel exists. A Parquet file names
//! each column's codec in its footer, which is not compressed, so the codec is read here
//! without decoding a page, and a file with a Brotli column is refused. A Parquet file
//! inside an archive would reach the kernel unseen, so an archive that holds one, or holds
//! another archive, is refused too, and so is an archive format this build cannot look
//! inside. The check reads content, not the file name, and reads a file's end as well as
//! its start, because that is where Parquet and zip readers look.
//!
//! Notebook code can still build such a file inside its own session; the reasons that is a
//! smaller matter are in docs/linting.md ("Dependencies and the hosted scan").

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};

const PARQUET: &[u8; 4] = b"PAR1";
const PARQUET_ENCRYPTED: &[u8; 4] = b"PARE";
const ZIP: &[u8; 4] = b"PK\x03\x04";
const ZIP_EMPTY: &[u8; 4] = b"PK\x05\x06";
const GZIP: &[u8; 2] = b"\x1f\x8b";
/// `CompressionCodec.BROTLI` in parquet.thrift.
const BROTLI: i64 = 4;
const MAX_FOOTER: u64 = 64 * 1024 * 1024;
const MAX_MEMBERS: usize = 4096;
const MAX_DEPTH: u8 = 32;
/// Enough of a file's start to see a tar header's magic at offset 257.
const HEAD: usize = 512;
/// Enough of a member's end to see a zip directory record behind the longest comment.
const TAIL: usize = 22 + 65_535;
/// More than a worker can hold (2 GiB memory, 1 GiB workspace).
const MAX_INFLATED: u64 = 4 * 1024 * 1024 * 1024;

/// Why an upload is refused; the text is returned to the caller.
#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum Refusal {
    BrotliParquet,
    UnreadableParquet,
    ParquetInArchive,
    NestedArchive,
    UnsupportedArchive,
    UnreadableArchive,
}

impl Refusal {
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::BrotliParquet => {
                "Brotli-compressed Parquet is refused; rewrite it with zstd or snappy."
            }
            Self::UnreadableParquet => {
                "This Parquet file's footer could not be read, so its compression is unknown."
            }
            Self::ParquetInArchive => {
                "An archive that contains a Parquet file is refused; upload the Parquet file itself."
            }
            Self::NestedArchive => {
                "An archive inside an archive is refused; upload the inner archive itself."
            }
            Self::UnsupportedArchive => {
                "This archive format cannot be inspected; upload zip or gzip, or the files themselves."
            }
            Self::UnreadableArchive => {
                "This archive could not be read, so its contents are unknown."
            }
        }
    }
}

/// Inspect a complete upload. `Ok` means nothing here would hand the kernel a Brotli page.
///
/// Readers find a Parquet footer and a zip directory from the END of a file, so a file is
/// judged by its tail as well as its head: bytes in front of either do not hide it.
pub(crate) fn inspect(file: &mut File) -> Result<(), Refusal> {
    let unreadable = |_| Refusal::UnreadableArchive;
    let size = file.seek(SeekFrom::End(0)).map_err(unreadable)?;
    file.seek(SeekFrom::Start(0)).map_err(unreadable)?;
    let mut head = [0u8; HEAD];
    let got = read_up_to(file, &mut head).map_err(unreadable)?;
    let head = head.get(..got).unwrap_or(&[]);
    let mut tail = [0u8; 4];
    let tail = if size >= 4 {
        file.seek(SeekFrom::Start(size - 4)).map_err(unreadable)?;
        file.read_exact(&mut tail).map_err(unreadable)?;
        &tail[..]
    } else {
        &[]
    };
    if opaque_archive(head) {
        return Err(Refusal::UnsupportedArchive);
    }
    let mut seen = 0u64;
    if is_parquet(head) || is_parquet(tail) {
        parquet(file)?;
    }
    // The zip reader looks for the directory at the end, as an unzipping notebook would.
    file.seek(SeekFrom::Start(0)).map_err(unreadable)?;
    match zip::ZipArchive::new(&mut *file) {
        Ok(archive) => zip_members(archive, &mut seen)?,
        Err(_) if head.starts_with(ZIP) || head.starts_with(ZIP_EMPTY) => {
            return Err(Refusal::UnreadableArchive);
        }
        Err(_) => {}
    }
    if head.starts_with(GZIP) {
        file.seek(SeekFrom::Start(0)).map_err(unreadable)?;
        let (head, tail) = ends(&mut flate2::read::MultiGzDecoder::new(file), &mut seen)?;
        member(&head, &tail)?;
    }
    Ok(())
}

fn is_parquet(bytes: &[u8]) -> bool {
    bytes.starts_with(PARQUET)
        || bytes.starts_with(PARQUET_ENCRYPTED)
        || bytes.ends_with(PARQUET)
        || bytes.ends_with(PARQUET_ENCRYPTED)
}

/// A container this build cannot look inside: bzip2, xz, zstd, lz4, 7z, rar, tar.
fn opaque_archive(head: &[u8]) -> bool {
    const MAGICS: [&[u8]; 6] = [
        b"BZh",
        b"\xfd7zXZ\x00",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
    ];
    MAGICS.iter().any(|magic| head.starts_with(magic))
        || head.get(257..262).is_some_and(|at| at == b"ustar")
}

/// Something found inside an archive, by its first bytes and its last.
fn member(head: &[u8], tail: &[u8]) -> Result<(), Refusal> {
    if is_parquet(head) || is_parquet(tail) {
        return Err(Refusal::ParquetInArchive);
    }
    let zip_directory = tail.windows(4).any(|at| at == ZIP_EMPTY);
    if head.starts_with(ZIP)
        || head.starts_with(ZIP_EMPTY)
        || head.starts_with(GZIP)
        || zip_directory
        || opaque_archive(head)
    {
        return Err(Refusal::NestedArchive);
    }
    Ok(())
}

/// The first `HEAD` bytes of a stream and its last `TAIL`, reading all of it. `seen` is
/// the running total inflated for this upload; past `MAX_INFLATED` the answer is "cannot
/// tell", which also bounds what a decompression bomb costs.
fn ends(source: &mut impl Read, seen: &mut u64) -> Result<(Vec<u8>, Vec<u8>), Refusal> {
    let mut head = Vec::with_capacity(HEAD);
    let mut tail: Vec<u8> = Vec::with_capacity(2 * TAIL);
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let got = source
            .read(&mut buffer)
            .map_err(|_| Refusal::UnreadableArchive)?;
        if got == 0 {
            break;
        }
        *seen += u64::try_from(got).map_err(|_| Refusal::UnreadableArchive)?;
        if *seen > MAX_INFLATED {
            return Err(Refusal::UnreadableArchive);
        }
        let chunk = buffer.get(..got).unwrap_or(&[]);
        if head.len() < HEAD {
            let want = (HEAD - head.len()).min(chunk.len());
            head.extend_from_slice(chunk.get(..want).unwrap_or(&[]));
        }
        tail.extend_from_slice(chunk);
        if tail.len() > 2 * TAIL {
            let drop = tail.len() - TAIL;
            tail.drain(..drop);
        }
    }
    if tail.len() > TAIL {
        let drop = tail.len() - TAIL;
        tail.drain(..drop);
    }
    Ok((head, tail))
}

fn zip_members(mut archive: zip::ZipArchive<&mut File>, seen: &mut u64) -> Result<(), Refusal> {
    if archive.len() > MAX_MEMBERS {
        return Err(Refusal::UnreadableArchive);
    }
    for index in 0..archive.len() {
        // An encrypted member, or one in a method this build cannot inflate, cannot be seen.
        let mut entry = archive
            .by_index(index)
            .map_err(|_| Refusal::UnreadableArchive)?;
        if entry.is_dir() {
            continue;
        }
        let (head, tail) = ends(&mut entry, seen)?;
        member(&head, &tail)?;
    }
    Ok(())
}

fn parquet(file: &mut File) -> Result<(), Refusal> {
    let bad = |_| Refusal::UnreadableParquet;
    let size = file.seek(SeekFrom::End(0)).map_err(bad)?;
    if size < 12 {
        return Err(Refusal::UnreadableParquet);
    }
    let mut tail = [0u8; 8];
    file.seek(SeekFrom::Start(size - 8)).map_err(bad)?;
    file.read_exact(&mut tail).map_err(bad)?;
    let (length, magic) = tail.split_at(4);
    // An encrypted footer ("PARE") hides the codecs.
    if magic != PARQUET {
        return Err(Refusal::UnreadableParquet);
    }
    let length = u64::from(u32::from_le_bytes(
        length.try_into().map_err(|_| Refusal::UnreadableParquet)?,
    ));
    if length == 0 || length > MAX_FOOTER || length > size - 12 {
        return Err(Refusal::UnreadableParquet);
    }
    file.seek(SeekFrom::Start(size - 8 - length)).map_err(bad)?;
    let mut footer = vec![0u8; usize::try_from(length).map_err(|_| Refusal::UnreadableParquet)?];
    file.read_exact(&mut footer).map_err(bad)?;
    match Thrift::new(&footer).file_metadata() {
        Some(false) => Ok(()),
        Some(true) => Err(Refusal::BrotliParquet),
        None => Err(Refusal::UnreadableParquet),
    }
}

fn read_up_to(source: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = buffer.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match source.read(rest)? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

// Thrift compact protocol type ids.
const T_STOP: u8 = 0;
const T_TRUE: u8 = 1;
const T_FALSE: u8 = 2;
const T_BYTE: u8 = 3;
const T_I16: u8 = 4;
const T_I32: u8 = 5;
const T_I64: u8 = 6;
const T_DOUBLE: u8 = 7;
const T_BINARY: u8 = 8;
const T_LIST: u8 = 9;
const T_SET: u8 = 10;
const T_MAP: u8 = 11;
const T_STRUCT: u8 = 12;
const T_UUID: u8 = 13;

/// Just enough of the Thrift compact protocol to walk a Parquet footer to each column
/// chunk's codec: FileMetaData.row_groups (4) → RowGroup.columns (1) →
/// ColumnChunk.meta_data (3) → ColumnMetaData.codec (4). Every method returns `None` on
/// input it cannot follow; nothing here indexes or allocates from a length it read.
struct Thrift<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Thrift<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn byte(&mut self) -> Option<u8> {
        let value = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(value)
    }

    fn varint(&mut self) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }

    fn zigzag(&mut self) -> Option<i64> {
        let raw = self.varint()?;
        let magnitude = i64::try_from(raw >> 1).ok()?;
        Some(if raw & 1 == 0 { magnitude } else { !magnitude })
    }

    fn advance(&mut self, count: u64) -> Option<()> {
        let end = self.at.checked_add(usize::try_from(count).ok()?)?;
        if end > self.bytes.len() {
            return None;
        }
        self.at = end;
        Some(())
    }

    /// The next field of a struct as (id, type); `None` type at the stop byte.
    fn field(&mut self, previous: i64) -> Option<(i64, Option<u8>)> {
        let header = self.byte()?;
        let kind = header & 0x0f;
        if kind == T_STOP {
            return Some((previous, None));
        }
        let delta = i64::from(header >> 4);
        let id = if delta == 0 {
            self.zigzag()?
        } else {
            previous.checked_add(delta)?
        };
        Some((id, Some(kind)))
    }

    /// A list or set header as (element type, count).
    fn list(&mut self) -> Option<(u8, u64)> {
        let header = self.byte()?;
        let count = match header >> 4 {
            15 => self.varint()?,
            n => u64::from(n),
        };
        Some((header & 0x0f, count))
    }

    fn skip(&mut self, kind: u8, depth: u8) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        match kind {
            T_TRUE | T_FALSE => Some(()),
            T_BYTE => self.advance(1),
            T_I16 | T_I32 | T_I64 => self.varint().map(|_| ()),
            T_DOUBLE => self.advance(8),
            T_UUID => self.advance(16),
            T_BINARY => {
                let length = self.varint()?;
                self.advance(length)
            }
            T_LIST | T_SET => {
                let (element, count) = self.list()?;
                for _ in 0..count {
                    // A boolean in a list is one byte; as a struct field it is in the header.
                    if element == T_TRUE || element == T_FALSE {
                        self.advance(1)?;
                    } else {
                        self.skip(element, depth + 1)?;
                    }
                }
                Some(())
            }
            T_MAP => {
                let count = self.varint()?;
                if count == 0 {
                    return Some(());
                }
                let kinds = self.byte()?;
                for _ in 0..count {
                    for kind in [kinds >> 4, kinds & 0x0f] {
                        if kind == T_TRUE || kind == T_FALSE {
                            self.advance(1)?;
                        } else {
                            self.skip(kind, depth + 1)?;
                        }
                    }
                }
                Some(())
            }
            T_STRUCT => {
                let mut id = 0;
                loop {
                    let (next, kind) = self.field(id)?;
                    let Some(kind) = kind else {
                        return Some(());
                    };
                    id = next;
                    self.skip(kind, depth + 1)?;
                }
            }
            _ => None,
        }
    }

    /// Walk a struct; `visit` is offered each field and says whether it consumed it.
    fn fields(&mut self, mut visit: impl FnMut(&mut Self, i64, u8) -> Option<bool>) -> Option<()> {
        let mut id = 0;
        loop {
            let (next, kind) = self.field(id)?;
            let Some(kind) = kind else {
                return Some(());
            };
            id = next;
            if !visit(self, id, kind)? {
                self.skip(kind, 0)?;
            }
        }
    }

    /// Each struct of a list of structs.
    fn structs(&mut self, mut each: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        let (element, count) = self.list()?;
        if element != T_STRUCT {
            return None;
        }
        for _ in 0..count {
            each(self)?;
        }
        Some(())
    }

    /// Whether any column chunk is Brotli; `None` when the footer cannot be followed or a
    /// column chunk does not state its codec (its metadata is elsewhere or encrypted).
    fn file_metadata(&mut self) -> Option<bool> {
        let mut brotli = false;
        self.fields(|reader, id, kind| {
            if id != 4 || kind != T_LIST {
                return Some(false);
            }
            reader.structs(|reader| {
                reader.fields(|reader, id, kind| {
                    if id != 1 || kind != T_LIST {
                        return Some(false);
                    }
                    reader.structs(|reader| {
                        let mut codec = None;
                        reader.fields(|reader, id, kind| {
                            if id != 3 || kind != T_STRUCT {
                                return Some(false);
                            }
                            reader.fields(|reader, id, kind| {
                                if id != 4 || kind != T_I32 {
                                    return Some(false);
                                }
                                codec = Some(reader.zigzag()?);
                                Some(true)
                            })?;
                            Some(true)
                        })?;
                        brotli |= codec? == BROTLI;
                        Some(())
                    })?;
                    Some(true)
                })
            })?;
            Some(true)
        })?;
        Some(brotli)
    }
}

/// The footer walk alone, for the fuzz target that feeds it bytes directly.
#[cfg(feature = "fuzzing")]
pub(crate) fn footer_has_brotli(footer: &[u8]) -> Option<bool> {
    Thrift::new(footer).file_metadata()
}

#[cfg(test)]
// Fixture bytes are built by hand: the casts and slices here are on values the test chose.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use std::io::Write;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    fn zigzag(value: i64) -> Vec<u8> {
        varint(((value << 1) ^ (value >> 63)) as u64)
    }

    /// A footer with one row group whose column chunks use `codecs`, surrounded by the
    /// other fields a real writer emits, so the walker has to skip them.
    fn footer(codecs: &[i64]) -> Vec<u8> {
        let mut out = vec![0x15]; // 1: version i32
        out.extend(zigzag(2));
        out.extend([0x19, 0x1c, 0x18, 0x01, b's', 0x00]); // 2: schema, one element {4: name}
        out.push(0x16); // 3: num_rows i64
        out.extend(zigzag(5));
        out.extend([0x19, 0x1c]); // 4: row_groups, one struct
        out.push(0x19); // RowGroup 1: columns
        out.push(((codecs.len() as u8) << 4) | T_STRUCT);
        for codec in codecs {
            out.push(0x26); // ColumnChunk 2: file_offset i64
            out.extend(zigzag(4));
            out.push(0x1c); // 3: meta_data struct
            out.push(0x15); // ColumnMetaData 1: type
            out.extend(zigzag(1));
            out.extend([0x19, 0x15, 0x00]); // 2: encodings [0]
            out.extend([0x19, 0x18, 0x01, b'c']); // 3: path_in_schema ["c"]
            out.push(0x15); // 4: codec
            out.extend(zigzag(*codec));
            out.push(0x16); // 5: num_values
            out.extend(zigzag(5));
            out.push(0x00); // end ColumnMetaData
            out.push(0x00); // end ColumnChunk
        }
        out.push(0x26); // RowGroup 3: num_rows (delta 2)
        out.extend(zigzag(5));
        out.push(0x00); // end RowGroup
        out.extend([0x18, 0x02, b'r', b's']); // 5: created_by (delta 1)
        out.push(0x00); // end FileMetaData
        out
    }

    fn parquet_bytes(footer: &[u8]) -> Vec<u8> {
        let mut out = b"PAR1pagebytes".to_vec();
        out.extend(footer);
        out.extend((footer.len() as u32).to_le_bytes());
        out.extend(b"PAR1");
        out
    }

    fn verdict(bytes: &[u8]) -> Result<(), Refusal> {
        let mut file = tempfile();
        file.write_all(bytes).unwrap();
        inspect(&mut file)
    }

    fn tempfile() -> File {
        let path = std::env::temp_dir().join(format!("upload-scan-{}", uuid::Uuid::new_v4()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(path).unwrap();
        file
    }

    fn zipped(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(&mut out);
        for (name, bytes) in members {
            writer
                .start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(bytes).unwrap();
        }
        writer.finish().unwrap();
        out.into_inner()
    }

    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn a_parquet_file_is_admitted_unless_a_column_is_brotli() {
        assert_eq!(verdict(&parquet_bytes(&footer(&[1, 6]))), Ok(()));
        assert_eq!(verdict(&parquet_bytes(&footer(&[0]))), Ok(()));
        assert_eq!(
            verdict(&parquet_bytes(&footer(&[6, 4]))),
            Err(Refusal::BrotliParquet)
        );
        assert_eq!(
            verdict(&parquet_bytes(&footer(&[4]))),
            Err(Refusal::BrotliParquet)
        );
    }

    #[test]
    fn a_footer_that_cannot_be_followed_is_refused() {
        let good = parquet_bytes(&footer(&[1]));
        for cut in 1..footer(&[1]).len() {
            let mut truncated = footer(&[1]);
            truncated.truncate(cut);
            assert_eq!(
                verdict(&parquet_bytes(&truncated)),
                Err(Refusal::UnreadableParquet),
                "footer cut at {cut}"
            );
        }
        assert_eq!(verdict(b"PAR1"), Err(Refusal::UnreadableParquet));
        let mut encrypted = good.clone();
        let end = encrypted.len();
        encrypted[end - 4..].copy_from_slice(b"PARE");
        assert_eq!(verdict(&encrypted), Err(Refusal::UnreadableParquet));
        let mut long = good;
        let end = long.len();
        long[end - 8..end - 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(verdict(&long), Err(Refusal::UnreadableParquet));
    }

    #[test]
    fn a_column_chunk_without_its_metadata_is_refused() {
        // RowGroup with one ColumnChunk that carries only file_offset.
        let footer = [
            0x15, 0x04, 0x39, 0x1c, 0x19, 0x1c, 0x26, 0x08, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            verdict(&parquet_bytes(&footer)),
            Err(Refusal::UnreadableParquet)
        );
    }

    #[test]
    fn archives_holding_parquet_or_archives_are_refused() {
        let parquet = parquet_bytes(&footer(&[1]));
        assert_eq!(
            verdict(&zipped(&[("a.csv", b"x,y\n1,2\n"), ("b.json", b"{}")])),
            Ok(())
        );
        assert_eq!(
            verdict(&zipped(&[("a.csv", b"x\n"), ("notes.txt", &parquet)])),
            Err(Refusal::ParquetInArchive)
        );
        assert_eq!(
            verdict(&zipped(&[("inner.bin", &zipped(&[("a.csv", b"x\n")]))])),
            Err(Refusal::NestedArchive)
        );
        assert_eq!(
            verdict(&zipped(&[("a.csv.gz", &gzipped(b"x\n"))])),
            Err(Refusal::NestedArchive)
        );
        assert_eq!(verdict(&gzipped(b"x,y\n1,2\n")), Ok(()));
        assert_eq!(verdict(&gzipped(&parquet)), Err(Refusal::ParquetInArchive));
        assert_eq!(
            verdict(&gzipped(&gzipped(b"x\n"))),
            Err(Refusal::NestedArchive)
        );
        assert_eq!(
            verdict(b"PK\x03\x04 not a zip"),
            Err(Refusal::UnreadableArchive)
        );
        assert_eq!(verdict(b"\x1f\x8b broken"), Err(Refusal::UnreadableArchive));
    }

    /// Files written by the kernel image's own pyarrow, polars, duckdb and geopandas
    /// (tests/fixtures/parquet), so the footer walker is held to what real writers emit.
    #[test]
    fn real_writers_footers_are_read() {
        macro_rules! fixture {
            ($name:literal) => {
                (
                    $name,
                    &include_bytes!(concat!("../tests/fixtures/parquet/", $name))[..],
                )
            };
        }
        let admitted = [
            fixture!("pyarrow-snappy.parquet"),
            fixture!("pyarrow-zstd.parquet"),
            fixture!("pyarrow-gzip.parquet"),
            fixture!("pyarrow-lz4.parquet"),
            fixture!("pyarrow-none.parquet"),
            fixture!("pyarrow-v1-pages-zstd.parquet"),
            fixture!("polars-zstd.parquet"),
            fixture!("duckdb-zstd.parquet"),
            fixture!("geopandas-snappy.parquet"),
        ];
        let refused = [
            fixture!("pyarrow-brotli.parquet"),
            fixture!("pyarrow-mixed-brotli.parquet"),
            fixture!("polars-brotli.parquet"),
            fixture!("duckdb-brotli.parquet"),
        ];
        for (name, bytes) in admitted {
            assert_eq!(verdict(bytes), Ok(()), "{name}");
        }
        for (name, bytes) in refused {
            assert_eq!(verdict(bytes), Err(Refusal::BrotliParquet), "{name}");
            assert_eq!(
                verdict(&zipped(&[("data.bin", bytes)])),
                Err(Refusal::ParquetInArchive),
                "{name} in a zip"
            );
        }
    }

    #[test]
    fn bytes_in_front_do_not_hide_a_parquet_file_or_a_zip() {
        let brotli = include_bytes!("../tests/fixtures/parquet/pyarrow-brotli.parquet");
        let zstd = include_bytes!("../tests/fixtures/parquet/pyarrow-zstd.parquet");
        let prefixed = |bytes: &[u8]| [b"id,name\n1,x\n".as_slice(), bytes].concat();
        assert_eq!(verdict(&prefixed(brotli)), Err(Refusal::BrotliParquet));
        assert_eq!(verdict(&prefixed(zstd)), Ok(()));
        let archive = zipped(&[("data.bin", brotli.as_slice())]);
        assert_eq!(verdict(&prefixed(&archive)), Err(Refusal::ParquetInArchive));
        // Inside an archive, the same two disguises.
        assert_eq!(
            verdict(&zipped(&[("notes.txt", &prefixed(brotli))])),
            Err(Refusal::ParquetInArchive)
        );
        assert_eq!(
            verdict(&zipped(&[("notes.txt", &prefixed(&archive))])),
            Err(Refusal::NestedArchive)
        );
        assert_eq!(
            verdict(&gzipped(&prefixed(brotli))),
            Err(Refusal::ParquetInArchive)
        );
    }

    #[test]
    fn archive_formats_that_cannot_be_inspected_are_refused() {
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        for head in [
            b"BZh91AY&SY".as_slice(),
            b"\xfd7zXZ\x00\x00",
            b"\x28\xb5\x2f\xfd\x00",
            b"\x04\x22\x4d\x18\x00",
            b"7z\xbc\xaf\x27\x1c\x00",
            b"Rar!\x1a\x07\x00",
            &tar,
        ] {
            assert_eq!(verdict(head), Err(Refusal::UnsupportedArchive));
            assert_eq!(
                verdict(&zipped(&[("inner", head)])),
                Err(Refusal::NestedArchive)
            );
            assert_eq!(verdict(&gzipped(head)), Err(Refusal::NestedArchive));
        }
    }

    #[test]
    fn other_content_is_admitted() {
        assert_eq!(verdict(b""), Ok(()));
        assert_eq!(verdict(b"a,b\n1,2\n"), Ok(()));
        assert_eq!(verdict(b"{\"a\": 1}"), Ok(()));
        assert_eq!(verdict(b"PA"), Ok(()));
    }

    mod properties {
        use super::*;
        use proptest::{collection::vec, prelude::*};

        /// Bytes that begin and end with the markers the scanner branches on.
        fn marked() -> impl Strategy<Value = Vec<u8>> {
            let marker = || {
                prop_oneof![
                    Just(&b""[..]),
                    Just(&PARQUET[..]),
                    Just(&PARQUET_ENCRYPTED[..]),
                    Just(&ZIP[..]),
                    Just(&ZIP_EMPTY[..]),
                    Just(&GZIP[..]),
                ]
            };
            (marker(), vec(any::<u8>(), 0..1024), marker())
                .prop_map(|(head, body, tail)| [head, &body, tail].concat())
        }

        /// A well-formed upload of each kind the scanner opens.
        fn well_formed() -> impl Strategy<Value = Vec<u8>> {
            let codecs = vec(0i64..=8, 1..=14);
            prop_oneof![
                codecs.clone().prop_map(|c| parquet_bytes(&footer(&c))),
                codecs
                    .clone()
                    .prop_map(|c| zipped(&[("a.bin", &parquet_bytes(&footer(&c)))])),
                codecs.prop_map(|c| gzipped(&parquet_bytes(&footer(&c)))),
                vec(any::<u8>(), 0..256).prop_map(|b| zipped(&[("a.txt", &b), ("b.txt", &b)])),
                vec(any::<u8>(), 0..256).prop_map(|b| gzipped(&b)),
            ]
        }

        proptest! {
            #[test]
            fn any_bytes_get_one_verdict(bytes in prop_oneof![vec(any::<u8>(), 0..2048), marked()]) {
                prop_assert_eq!(verdict(&bytes), verdict(&bytes));
            }

            #[test]
            fn a_damaged_upload_gets_one_verdict(
                mut bytes in well_formed(),
                edits in vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
                cut in any::<prop::sample::Index>(),
                truncate in any::<bool>(),
            ) {
                for (at, byte) in edits {
                    let at = at.index(bytes.len());
                    bytes[at] = byte;
                }
                if truncate {
                    bytes.truncate(cut.index(bytes.len()));
                }
                prop_assert_eq!(verdict(&bytes), verdict(&bytes));
            }

            #[test]
            fn any_footer_bytes_are_walked_to_an_end(bytes in vec(any::<u8>(), 0..4096)) {
                let _ = Thrift::new(&bytes).file_metadata();
            }

            #[test]
            fn a_brotli_column_is_refused_wherever_it_sits(
                codecs in vec(0i64..=8, 1..=14),
                front in vec(any::<u8>(), 0..600),
            ) {
                // 4 is CompressionCodec.BROTLI in parquet.thrift, written out so that this
                // test does not move with the constant it checks.
                let brotli = codecs.contains(&4);
                let file = parquet_bytes(&footer(&codecs));
                let expected = if brotli { Err(Refusal::BrotliParquet) } else { Ok(()) };
                prop_assert_eq!(verdict(&file), expected);
                // Bytes in front may make the upload something else that is refused, but
                // they never get a Brotli column admitted.
                if brotli {
                    prop_assert!(verdict(&[front, file].concat()).is_err());
                }
            }

            #[test]
            fn a_parquet_file_in_an_archive_is_refused(
                codecs in vec(0i64..=8, 1..=14),
                others in vec(vec(any::<u8>(), 0..64), 0..4),
                place in any::<prop::sample::Index>(),
            ) {
                let parquet = parquet_bytes(&footer(&codecs));
                let names: Vec<String> = (0..=others.len()).map(|i| format!("m{i}")).collect();
                let mut members: Vec<&[u8]> = others.iter().map(Vec::as_slice).collect();
                members.insert(place.index(others.len() + 1), &parquet);
                let pairs: Vec<(&str, &[u8])> =
                    names.iter().map(String::as_str).zip(members).collect();
                prop_assert!(verdict(&zipped(&pairs)).is_err());
                prop_assert!(verdict(&gzipped(&parquet)).is_err());
            }
        }
    }
}
