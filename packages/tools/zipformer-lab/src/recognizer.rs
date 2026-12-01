//! Linux x86-64, sherpa-onnx 2.0.3 C API. The caller verifies the two local
//! wheel libraries and five model assets before entering this module.
use mrml_linux::DynamicLibrary;
use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;
use std::ptr::NonNull;
type Str = *const c_char;
type Handle = *const c_void;

#[repr(C)]
#[derive(Default)]
struct ModelConfig {
    transducer: [Str; 3],
    paraformer: [Str; 2],
    zipformer_ctc: Str,
    tokens: Str,
    threads: i32,
    provider: Str,
    debug: i32,
    model_type: Str,
    modeling_unit: Str,
    bpe_vocab: Str,
    tokens_buf: Str,
    tokens_buf_size: i32,
    nemo_ctc: Str,
    tone_ctc: Str,
}
#[repr(C)]
#[derive(Default)]
struct Config {
    sample_rate: i32,
    feature_dim: i32,
    model: ModelConfig,
    decoding: Str,
    active_paths: i32,
    endpoint: i32,
    trailing_silence: [f32; 2],
    utterance_length: f32,
    hotwords: Str,
    hotwords_score: f32,
    // Nested CTC FST config ends with alignment padding before the next pointer.
    ctc_graph: Str,
    ctc_max_active: i32,
    rule_fsts: Str,
    rule_fars: Str,
    blank_penalty: f32,
    hotwords_buf: Str,
    hotwords_size: i32,
    homophone: [Str; 3],
}
#[repr(C)]
struct RecognitionResult {
    text: Str,
    tokens: Str,
    tokens_arr: *const Str,
    timestamps: *const f32,
    count: i32,
    json: Str,
}

// Checked against sizeof/offsetof in the exact x86-64 2.0.3 C header.
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Config>() == 272 && size_of::<ModelConfig>() == 136);
    assert!(size_of::<RecognitionResult>() == 48);
    assert!(offset_of!(Config, model) == 8 && offset_of!(Config, ctc_graph) == 192);
    assert!(offset_of!(Config, homophone) == 248 && offset_of!(ModelConfig, tokens) == 48);
    assert!(offset_of!(ModelConfig, bpe_vocab) == 96 && offset_of!(ModelConfig, tone_ctc) == 128);
    assert!(offset_of!(RecognitionResult, json) == 40);
};

struct Api {
    // Keep function addresses valid until after the last stream and recognizer.
    _lib: DynamicLibrary,
    create: unsafe extern "C" fn(*const Config) -> Handle,
    destroy: unsafe extern "C" fn(Handle),
    stream: unsafe extern "C" fn(Handle) -> Handle,
    destroy_stream: unsafe extern "C" fn(Handle),
    accept: unsafe extern "C" fn(Handle, i32, *const f32, i32),
    ready: unsafe extern "C" fn(Handle, Handle) -> i32,
    decode: unsafe extern "C" fn(Handle, Handle),
    finish: unsafe extern "C" fn(Handle),
    result: unsafe extern "C" fn(Handle, Handle) -> *const RecognitionResult,
    destroy_result: unsafe extern "C" fn(*const RecognitionResult),
}
impl Api {
    fn open(path: &Path) -> Result<Self, String> {
        let name = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|e| e.to_string())?;
        let lib = DynamicLibrary::open(&name).ok_or("cannot open the pinned sherpa C API")?;
        macro_rules! symbol {
            ($name:literal) => {{
                let symbol = lib.symbol($name).ok_or("missing sherpa C API symbol")?;
                // SAFETY: each constant name and its concrete destination type match
                // the pinned 2.0.3 C header on x86-64 Linux. The table owns the library.
                unsafe { std::mem::transmute::<*mut c_void, _>(symbol) }
            }};
        }
        Ok(Self {
            create: symbol!(c"SherpaOnnxCreateOnlineRecognizer"),
            destroy: symbol!(c"SherpaOnnxDestroyOnlineRecognizer"),
            stream: symbol!(c"SherpaOnnxCreateOnlineStream"),
            destroy_stream: symbol!(c"SherpaOnnxDestroyOnlineStream"),
            accept: symbol!(c"SherpaOnnxOnlineStreamAcceptWaveform"),
            ready: symbol!(c"SherpaOnnxIsOnlineStreamReady"),
            decode: symbol!(c"SherpaOnnxDecodeOnlineStream"),
            finish: symbol!(c"SherpaOnnxOnlineStreamInputFinished"),
            result: symbol!(c"SherpaOnnxGetOnlineStreamResult"),
            destroy_result: symbol!(c"SherpaOnnxDestroyOnlineRecognizerResult"),
            _lib: lib,
        })
    }
}
pub struct Recognizer {
    api: Api,
    handle: NonNull<c_void>,
}
impl Recognizer {
    pub fn new(library: &Path, paths: &[CString; 5]) -> Result<Self, String> {
        let api = Api::open(library)?;
        let cfg = Config {
            sample_rate: 16000,
            feature_dim: 80,
            decoding: c"greedy_search".as_ptr(),
            model: ModelConfig {
                transducer: [paths[0].as_ptr(), paths[1].as_ptr(), paths[2].as_ptr()],
                tokens: paths[3].as_ptr(),
                bpe_vocab: paths[4].as_ptr(),
                threads: 1,
                provider: c"cpu".as_ptr(),
                modeling_unit: c"bpe".as_ptr(),
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: complete repr(C) config, valid terminated paths through this
        // synchronous constructor. The library copies configuration at creation.
        let handle = unsafe { (api.create)(&cfg) };
        Ok(Self {
            api,
            handle: NonNull::new(handle.cast_mut()).ok_or("recognizer creation failed")?,
        })
    }
    pub fn stream(&self) -> Result<Stream<'_>, String> {
        let handle = self.handle.as_ptr();
        // SAFETY: the recognizer is live; each call returns a fresh stream.
        let stream = unsafe { (self.api.stream)(handle) };
        Ok(Stream {
            owner: self,
            ptr: NonNull::new(stream.cast_mut()).ok_or("stream creation failed")?,
        })
    }
    pub fn transcribe(&self, rate: u32, pcm: &[i16]) -> Result<String, String> {
        let stream = self.stream()?;
        let n = (rate / 50) as usize;
        for samples in pcm.chunks(n) {
            stream.feed_pcm(rate, samples)?;
        }
        stream.finalize(rate)
    }
}
pub struct Stream<'a> {
    owner: &'a Recognizer,
    ptr: NonNull<c_void>,
}
impl Stream<'_> {
    pub fn feed_pcm(&self, rate: u32, samples: &[i16]) -> Result<(), String> {
        // Both recorded modes support 16 kHz or 22.05 kHz in chunks up to 20 ms.
        let mut chunk = [0.0; 441];
        if samples.len() > chunk.len() || !matches!(rate, 16000 | 22050) {
            return Err("unsupported PCM chunk".into());
        }
        for (dst, &sample) in chunk.iter_mut().zip(samples) {
            *dst = f32::from(sample) / 32768.0;
        }
        self.feed(rate, &chunk[..samples.len()])
    }
    pub fn finalize(self, rate: u32) -> Result<String, String> {
        let silence = [0.0; 441];
        for _ in 0..40 {
            self.feed(rate, &silence[..(rate / 50) as usize])?;
        }
        // SAFETY: this fresh stream has received its complete recording and tail.
        unsafe { (self.owner.api.finish)(self.ptr.as_ptr()) };
        self.drain()?;
        // SAFETY: stream belongs to this recognizer. The C API owns the text
        // until destroy_result; copy the text before releasing the result.
        unsafe {
            let ptr = (self.owner.api.result)(self.owner.handle.as_ptr(), self.ptr.as_ptr());
            let result = ptr.as_ref().ok_or("missing final result")?;
            let text = if result.text.is_null() {
                Err("missing final text".into())
            } else {
                CStr::from_ptr(result.text)
                    .to_str()
                    .map(str::trim)
                    .map(str::to_owned)
                    .map_err(|e| e.to_string())
            };
            (self.owner.api.destroy_result)(ptr);
            text
        }
    }
    fn feed(&self, rate: u32, samples: &[f32]) -> Result<(), String> {
        // SAFETY: this synchronous call consumes exactly the borrowed 20 ms
        // slice (or final short slice), whose length fits the signed ABI count.
        unsafe {
            (self.owner.api.accept)(
                self.ptr.as_ptr(),
                rate as i32,
                samples.as_ptr(),
                samples.len() as i32,
            )
        };
        self.drain()
    }
    fn drain(&self) -> Result<(), String> {
        let r = self.owner.handle.as_ptr();
        let s = self.ptr.as_ptr();
        for _ in 0..32 {
            // SAFETY: the stream borrows its creating recognizer and only ready
            // states enter decode. Both remain valid throughout this call.
            unsafe {
                if (self.owner.api.ready)(r, s) == 0 {
                    return Ok(());
                }
                (self.owner.api.decode)(r, s);
            }
        }
        Err("decoder did not drain a bounded chunk".into())
    }
}
impl Drop for Stream<'_> {
    fn drop(&mut self) {
        // SAFETY: this owner destroys its unique stream exactly once.
        unsafe { (self.owner.api.destroy_stream)(self.ptr.as_ptr()) }
    }
}
impl Drop for Recognizer {
    fn drop(&mut self) {
        // SAFETY: all borrowing streams have ended; the library is still live.
        unsafe { (self.api.destroy)(self.handle.as_ptr()) }
    }
}
