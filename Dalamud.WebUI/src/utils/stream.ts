const SHARED_TEXT_DECODER = new TextDecoder();

export function decodeJsonStream<T>(view: DataView): T {
  if (!view || view.byteLength === 0) {
    throw new Error('Cannot decode empty WebView stream payload.');
  }

  let bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  if (typeof SharedArrayBuffer !== 'undefined' && view.buffer instanceof SharedArrayBuffer) {
    bytes = bytes.slice();
  }

  return JSON.parse(SHARED_TEXT_DECODER.decode(bytes)) as T;
}
