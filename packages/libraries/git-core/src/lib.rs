//! Host-independent codecs for Git objects, packs and pack indexes.
//! Repository files, transport, credentials and signing policy remain in their owners.

#![no_std]
#![forbid(unsafe_code)]

mod deflate;
mod inflate;
mod object;
mod object_id_set;
mod pack;
mod pack_delta;
mod pack_index;
mod sha1;
mod pkt_line;

pub use deflate::{DeflateOutput, STREAM_SCRATCH_BYTES, encode_zlib, stream_zlib};
#[cfg(feature = "direct_id_fixture")]
pub use inflate::hash_non_delta_payload;
pub use inflate::{InflateByteReader, InflateError, inflate_zlib_reader};
pub use object::{
    Commit, Object, ObjectError, ObjectKind, TreeEntry, decode_loose_object,
    decode_loose_object_bounded, encode_loose_object, encode_loose_object_with_format,
    parse_tree, parse_tree_with_format, valid_timezone,
};
pub use object_id_set::{ObjectIdMap, ObjectIdSet};
pub use pack::{
    PackError, PackObject, PackStreamEncoder, PackStreamOutput, encode_pack,
    encode_pack_with_format, hash_object, parse_pack, parse_pack_with_format,
    parse_pack_with_index, parse_pack_with_index_bounded, write_pack_without_deltas,
};
#[cfg(feature = "paged_index_fixture")]
pub use pack_index::paged_sha1::with_stock_paged_index_rows;
pub use pack_index::{
    DEFAULT_MAX_PACK_INDEX_OBJECTS, PackIndex, PackIndexEntry, PackIndexError,
    build_pack_index_v2, parse_pack_index_v2,
};
pub use sha1::{GitObjectHasher, ObjectFormat, ObjectId, Sha1};
pub use pkt_line::{MAX_PKT_LINE_BYTES, PktLineHex, decode_pkt_line_header, encode_pkt_line_header};
