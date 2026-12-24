const zlib = require('zlib');
const lzma = require('lzma-native');
const { MAX_DECOMPRESSED_SIZE } = require('../constants');

const toInputBuffer = (data) =>
  Buffer.isBuffer(data) ? data : Buffer.from(data, 'utf8');

const normalizeCompressionLevel = (compressionLevel) => {
  if (!Number.isInteger(compressionLevel) || compressionLevel < 0 || compressionLevel > 9) {
    throw new Error('Compression level must be an integer between 0 and 9');
  }

  return compressionLevel;
};

exports.compress = async (data, compressionLevel = 3, isText = true) => {
  try {
    compressionLevel = normalizeCompressionLevel(compressionLevel);

    const input = toInputBuffer(data);
    const brotliQuality = Math.min(Math.max(Math.floor(compressionLevel / 2), 1), 11);
    const lzmaLevel = Math.min(compressionLevel, 9);

    const brotliParams = {
      params: {
        [zlib.constants.BROTLI_PARAM_MODE]: isText ? zlib.constants.BROTLI_MODE_TEXT : zlib.constants.BROTLI_MODE_GENERIC,
        [zlib.constants.BROTLI_PARAM_QUALITY]: brotliQuality,
        [zlib.constants.BROTLI_PARAM_SIZE_HINT]: input.length,
        [zlib.constants.BROTLI_PARAM_LGWIN]: 24
      }
    };

    const brotliCompressed = await new Promise((resolve, reject) => {
      zlib.brotliCompress(input, brotliParams, (err, compressed) => {
        if (err) reject(err);
        if (!err) resolve(compressed);
      });
    });

    const lzmaCompressed = await lzma.compress(brotliCompressed, lzmaLevel);
    return lzmaCompressed;
  } catch (error) {
    throw new Error('Compression error');
  }
};

// Streaming LZMA decode with a hard output ceiling: the stream is destroyed as soon
// as the budget is exceeded, so a small payload can never expand into gigabytes.
const decompressLzmaCapped = (data, maxOutputLength) => new Promise((resolve, reject) => {
  const decoder = lzma.createDecompressor();
  const chunks = [];
  let total = 0;
  let settled = false;

  const fail = (err) => {
    if (settled) return;
    settled = true;
    try { decoder.destroy(); } catch (e) { /* already gone */ }
    reject(err);
  };

  decoder.on('data', (chunk) => {
    if (settled) return;
    total += chunk.length;
    if (total > maxOutputLength) {
      fail(new Error('Decompressed data exceeds the size limit'));
      return;
    }
    chunks.push(chunk);
  });

  decoder.on('error', fail);
  decoder.on('end', () => {
    if (settled) return;
    settled = true;
    resolve(Buffer.concat(chunks, total));
  });

  decoder.end(data);
});

const decompressBrotliCapped = (data, maxOutputLength) => new Promise((resolve, reject) => {
  zlib.brotliDecompress(data, { maxOutputLength }, (err, decompressed) => {
    if (err) reject(err);
    else resolve(decompressed);
  });
});

exports.decompress = async (data, maxOutputLength = MAX_DECOMPRESSED_SIZE) => {
  try {
    if (!Number.isSafeInteger(maxOutputLength) || maxOutputLength < 1) {
      throw new RangeError('maxOutputLength must be a positive safe integer');
    }

    // Never allow a caller to raise the ceiling above the configured hard limit
    const budget = Math.min(maxOutputLength, MAX_DECOMPRESSED_SIZE);
    const lzmaDecompressed = await decompressLzmaCapped(toInputBuffer(data), budget);
    const brotliDecompressed = await decompressBrotliCapped(lzmaDecompressed, budget);

    return brotliDecompressed;
  } catch (error) {
    throw new Error('Decompression error');
  }
};
