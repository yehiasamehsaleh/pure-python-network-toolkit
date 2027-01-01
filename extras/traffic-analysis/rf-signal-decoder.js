#!/usr/bin/env node
'use strict';

// rf-signal-decoder.js - Decode RF signal captures (IQ data / WAV files).
// Supports OOK (On-Off Keying), AM, FM demodulation, and signal info/FFT.
// Zero dependencies (Node stdlib only). For authorized forensic/CTF use.
//
// How each mode works:
//   OOK: On-Off Keying is used by 433MHz devices (garage remotes, sensors).
//        Decode binary pattern from the carrier envelope.
//   AM:  Amplitude Modulation - envelope detection + low-pass filter.
//   FM:  Frequency Modulation - instantaneous frequency via phase difference.
//   Info: WAV/IQ metadata + peak frequency via radix-2 FFT.

const fs = require('fs');
const path = require('path');
const os = require('os');

const USAGE = `rf-signal-decoder.js - Decode RF signal captures (IQ / WAV)

Usage:
  node rf-signal-decoder.js --ook <file> [--threshold N] [--rate N] [--raw]
  node rf-signal-decoder.js --am <file> [--carrier N] [--output out.wav]
  node rf-signal-decoder.js --fm <file> [--rate N] [--output out.wav]
  node rf-signal-decoder.js --info <file>
  node rf-signal-decoder.js --selftest

Modes:
  --ook <file>      Decode On-Off Keying (binary pattern from carrier)
  --am <file>       AM demodulation (envelope detection)
  --fm <file>       FM demodulation (instantaneous frequency)
  --info <file>     WAV/IQ metadata + peak frequencies via FFT

Options:
  --threshold N     OOK threshold (0-1, auto if omitted)
  --rate N          --ook: samples per symbol (auto-detect from shortest run)
                    --am/--fm on raw I/Q data: samples per second (default 2048000)
  --raw             Output raw bits without grouping
  --carrier N       AM carrier frequency for bandpass (Hz)
  --output <file>   Write demodulated audio to WAV
  --selftest        Run self-tests`;

// ======================== WAV Parsing ========================

function parseWav(buf) {
  if (buf.length < 44) throw new Error('Too short for WAV');
  const riff = buf.toString('ascii', 0, 4);
  const wave = buf.toString('ascii', 8, 12);
  if (riff !== 'RIFF' || wave !== 'WAVE') throw new Error('Not a WAVE file');

  let pos = 12;
  let fmt = null;
  let dataStart = 0;
  let dataSize = 0;

  while (pos + 8 <= buf.length) {
    const id = buf.toString('ascii', pos, pos + 4);
    const size = buf.readUInt32LE(pos + 4);
    if (id === 'fmt ') {
      if (pos + 8 + 16 > buf.length) throw new Error('fmt chunk truncated');
      fmt = {
        audioFormat: buf.readUInt16LE(pos + 8),
        numChannels: buf.readUInt16LE(pos + 10),
        sampleRate: buf.readUInt32LE(pos + 12),
        byteRate: buf.readUInt32LE(pos + 16),
        blockAlign: buf.readUInt16LE(pos + 20),
        bitsPerSample: buf.readUInt16LE(pos + 22),
      };
    } else if (id === 'data') {
      dataStart = pos + 8;
      dataSize = size;
    }
    pos += 8 + size;
    if (size % 2 !== 0) pos++; // pad byte
  }

  if (!fmt) throw new Error('No fmt chunk found');
  if (dataStart === 0) throw new Error('No data chunk found');

  const actualDataSize = Math.min(dataSize, buf.length - dataStart);

  return {
    fmt,
    dataStart,
    dataSize: actualDataSize,
    duration: actualDataSize / fmt.byteRate,
    totalSamples: Math.floor(actualDataSize / (fmt.bitsPerSample / 8) / fmt.numChannels),
  };
}

function readSamples(buf, wavInfo) {
  const { fmt, dataStart, dataSize } = wavInfo;
  const bps = fmt.bitsPerSample;
  const ch = fmt.numChannels;
  const bytesPerSample = bps / 8;
  const nSamples = Math.floor(dataSize / (bytesPerSample * ch));
  if (![8, 16, 24, 32].includes(bps) && !(bps === 64 && fmt.audioFormat === 3)) throw new Error(bps + '-bit samples are not supported');
  const samples = new Float64Array(nSamples);

  for (let i = 0; i < nSamples; i++) {
    const off = dataStart + i * bytesPerSample * ch;
    let val = 0;
    if (bps === 8) {
      // unsigned 8-bit
      val = (buf[off] - 128) / 128;
    } else if (bps === 16) {
      val = buf.readInt16LE(off) / 32768;
    } else if (bps === 24) {
      val = buf.readIntLE(off, 3) / 8388608;
    } else if (bps === 64 && fmt.audioFormat === 3) {
      val = buf.readDoubleLE(off);
    } else if (bps === 32 && fmt.audioFormat === 3) {
      // IEEE float
      val = buf.readFloatLE(off);
    } else if (bps === 32) {
      val = buf.readInt32LE(off) / 2147483648;
    }
    samples[i] = val;
  }
  return samples;
}

function readIQ(buf) {
  // Raw IQ: interleaved float32 I, Q pairs
  const nPairs = Math.floor(buf.length / 8);
  const iq = [];
  for (let i = 0; i < nPairs; i++) {
    iq.push({
      re: buf.readFloatLE(i * 8),
      im: buf.readFloatLE(i * 8 + 4),
    });
  }
  return iq;
}

// ======================== WAV Writing ========================

function buildWavBuffer(samples, sampleRate) {
  const nSamples = samples.length;
  const bps = 16;
  const dataSize = nSamples * 2;
  const buf = Buffer.alloc(44 + dataSize);

  buf.write('RIFF', 0);
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write('WAVE', 8);
  buf.write('fmt ', 12);
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20);       // PCM
  buf.writeUInt16LE(1, 22);       // mono
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(bps, 34);
  buf.write('data', 36);
  buf.writeUInt32LE(dataSize, 40);

  for (let i = 0; i < nSamples; i++) {
    let v = Math.max(-1, Math.min(1, samples[i]));
    buf.writeInt16LE(Math.round(v * 32767), 44 + i * 2);
  }
  return buf;
}

// ======================== FFT ========================

function fft(re, im) {
  const n = re.length;
  if (n <= 1) return;

  // Bit-reversal permutation
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    while (j & bit) { j ^= bit; bit >>= 1; }
    j ^= bit;
    if (i < j) {
      [re[i], re[j]] = [re[j], re[i]];
      [im[i], im[j]] = [im[j], im[i]];
    }
  }

  // Cooley-Tukey
  for (let len = 2; len <= n; len *= 2) {
    const ang = -2 * Math.PI / len;
    const wRe = Math.cos(ang);
    const wIm = Math.sin(ang);
    for (let i = 0; i < n; i += len) {
      let curRe = 1, curIm = 0;
      for (let j = 0; j < len / 2; j++) {
        const a = i + j;
        const b = i + j + len / 2;
        const tRe = curRe * re[b] - curIm * im[b];
        const tIm = curRe * im[b] + curIm * re[b];
        re[b] = re[a] - tRe;
        im[b] = im[a] - tIm;
        re[a] += tRe;
        im[a] += tIm;
        const newCurRe = curRe * wRe - curIm * wIm;
        curIm = curRe * wIm + curIm * wRe;
        curRe = newCurRe;
      }
    }
  }
}

function nextPow2(n) {
  let p = 1;
  while (p < n) p *= 2;
  return p;
}

function computeSpectrum(samples, sampleRate) {
  const n = nextPow2(samples.length);
  const re = new Float64Array(n);
  const im = new Float64Array(n);
  for (let i = 0; i < samples.length; i++) re[i] = samples[i];

  fft(re, im);

  // Magnitude spectrum (positive frequencies only)
  const halfN = n / 2;
  const mags = new Float64Array(halfN);
  const freqs = new Float64Array(halfN);
  for (let i = 0; i < halfN; i++) {
    mags[i] = Math.sqrt(re[i] * re[i] + im[i] * im[i]);
    freqs[i] = i * sampleRate / n;
  }
  return { mags, freqs };
}

function findPeaks(mags, freqs, count) {
  const indexed = [];
  for (let i = 1; i < mags.length; i++) {
    indexed.push({ freq: freqs[i], mag: mags[i] });
  }
  indexed.sort((a, b) => b.mag - a.mag);
  return indexed.slice(0, count);
}

// ======================== OOK Decoder ========================

function decodeOOK(samples, opts) {
  const threshold = opts.threshold;
  const samplesPerSymbol = opts.rate;
  const sampleRate = opts.sampleRate || 44100;

  // Determine smoothing window: must span several carrier periods to produce
  // a smooth envelope. When samplesPerSymbol is known, use sps/4.
  // When unknown, detect carrier via FFT and use 3x its period.
  let windowSize;
  if (opts.envelope) {
    windowSize = 1; // the magnitude of I/Q data has no carrier to smooth away
  } else if (samplesPerSymbol && samplesPerSymbol > 1) {
    windowSize = Math.max(2, Math.floor(samplesPerSymbol / 4));
  } else {
    // Auto-detect carrier frequency from the dominant FFT peak
    const fftLen = nextPow2(Math.min(samples.length, 65536));
    const re = new Float64Array(fftLen);
    const im = new Float64Array(fftLen);
    for (let i = 0; i < Math.min(samples.length, fftLen); i++) re[i] = samples[i];
    fft(re, im);
    let maxMag = 0, maxBin = 1;
    for (let i = 1; i < fftLen / 2; i++) {
      const mag = re[i] * re[i] + im[i] * im[i];
      if (mag > maxMag) { maxMag = mag; maxBin = i; }
    }
    const carrierHz = maxBin * sampleRate / fftLen;
    const carrierPeriodSamples = sampleRate / carrierHz;
    // Smooth over ~3 carrier periods for a clean envelope
    windowSize = Math.max(2, Math.round(carrierPeriodSamples * 3));
  }

  // Envelope detection: absolute value + moving average
  const envelope = new Float64Array(samples.length);
  let runSum = 0;
  for (let i = 0; i < samples.length; i++) {
    runSum += Math.abs(samples[i]);
    if (i >= windowSize) runSum -= Math.abs(samples[i - windowSize]);
    envelope[i] = runSum / Math.min(i + 1, windowSize);
  }

  // Auto-threshold if not provided
  let th = threshold;
  if (th === undefined || th === null) {
    let maxEnv = 0;
    for (let i = 0; i < envelope.length; i++) {
      if (envelope[i] > maxEnv) maxEnv = envelope[i];
    }
    th = maxEnv * 0.35;
  }

  // Convert to binary by threshold
  const bits = new Uint8Array(envelope.length);
  for (let i = 0; i < envelope.length; i++) {
    bits[i] = envelope[i] >= th ? 1 : 0;
  }

  // Find runs (consecutive same-value segments)
  const runs = [];
  let runStart = 0;
  for (let i = 1; i <= bits.length; i++) {
    if (i === bits.length || bits[i] !== bits[runStart]) {
      runs.push({ val: bits[runStart], len: i - runStart });
      runStart = i;
    }
  }

  // Auto-detect samples per symbol from shortest "on" run
  let sps = samplesPerSymbol;
  if (!sps) {
    const onRuns = runs.filter(r => r.val === 1).map(r => r.len);
    if (onRuns.length === 0) return { bitString: '', repeats: [], raw: bits };
    onRuns.sort((a, b) => a - b);
    // Use the median of the shortest 20% as the symbol width estimate
    const shortCount = Math.max(1, Math.floor(onRuns.length * 0.2));
    let sum = 0;
    for (let i = 0; i < shortCount; i++) sum += onRuns[i];
    sps = Math.round(sum / shortCount);
    if (sps < 1) sps = 1;
  }

  // Decode runs into bit string
  let bitString = '';
  for (const r of runs) {
    const nSymbols = Math.max(1, Math.round(r.len / sps));
    bitString += (r.val === 1 ? '1' : '0').repeat(nSymbols);
  }

  // Trim leading/trailing zeros
  bitString = bitString.replace(/^0+/, '').replace(/0+$/, '');

  // Find repeating pattern
  const repeats = findRepeats(bitString);

  return { bitString, repeats, samplesPerSymbol: sps, threshold: th };
}

function findRepeats(bits) {
  if (!bits || bits.length < 2) return [];

  // Try pattern lengths from shortest to half the string
  for (let pLen = 1; pLen <= bits.length / 2; pLen++) {
    const pat = bits.substring(0, pLen);
    let count = 0;
    let pos = 0;
    while (pos + pLen <= bits.length) {
      if (bits.substring(pos, pos + pLen) === pat) {
        count++;
        pos += pLen;
      } else {
        break;
      }
    }
    // Allow a partial trailing match
    if (count >= 2 && pos >= bits.length - pLen) {
      return [{ pattern: pat, count, coverage: pos / bits.length }];
    }
  }
  return [];
}

// ======================== AM Demodulation ========================

// isEnvelope: samples are the magnitude of I/Q data, which is the envelope already
function demodAM(samples, sampleRate, carrierHz, isEnvelope) {
  // Envelope detection via absolute value + low-pass filter
  const abs = new Float64Array(samples.length);
  for (let i = 0; i < samples.length; i++) abs[i] = Math.abs(samples[i]);

  // Low-pass filter: moving average with cutoff roughly sampleRate/carrier
  const cutoff = isEnvelope ? 0 : carrierHz || autoDetectCarrier(samples, sampleRate);
  const windowLen = isEnvelope ? 1 : Math.max(2, Math.round(sampleRate / (cutoff * 2)));
  const out = lowPass(abs, windowLen);

  // Remove DC offset
  let mean = 0;
  for (let i = 0; i < out.length; i++) mean += out[i];
  mean /= out.length;
  for (let i = 0; i < out.length; i++) out[i] -= mean;

  // Normalize
  let maxAbs = 0;
  for (let i = 0; i < out.length; i++) if (Math.abs(out[i]) > maxAbs) maxAbs = Math.abs(out[i]);
  if (maxAbs > 0) for (let i = 0; i < out.length; i++) out[i] /= maxAbs;

  return { samples: out, sampleRate, carrierHz: cutoff };
}

function lowPass(samples, windowLen) {
  const out = new Float64Array(samples.length);
  let sum = 0;
  for (let i = 0; i < samples.length; i++) {
    sum += samples[i];
    if (i >= windowLen) sum -= samples[i - windowLen];
    out[i] = sum / Math.min(i + 1, windowLen);
  }
  return out;
}

function autoDetectCarrier(samples, sampleRate) {
  // Use FFT to find the dominant frequency
  const n = nextPow2(Math.min(samples.length, 65536));
  const re = new Float64Array(n);
  const im = new Float64Array(n);
  for (let i = 0; i < Math.min(samples.length, n); i++) re[i] = samples[i];
  fft(re, im);

  let maxMag = 0, maxIdx = 1;
  for (let i = 1; i < n / 2; i++) {
    const mag = re[i] * re[i] + im[i] * im[i];
    if (mag > maxMag) { maxMag = mag; maxIdx = i; }
  }
  return maxIdx * sampleRate / n;
}

// ======================== FM Demodulation ========================

// I/Q data: the frequency is the angle from one sample to the next. The magnitude says nothing about it.
function demodFMIQ(iq, sampleRate) {
  const out = new Float64Array(iq.length);
  for (let i = 1; i < iq.length; i++) {
    const a = iq[i - 1], b = iq[i];
    out[i] = Math.atan2(b.im * a.re - b.re * a.im, b.re * a.re + b.im * a.im) / (2 * Math.PI) * sampleRate;
  }
  if (iq.length > 1) out[0] = out[1];
  // The mean is the distance of the carrier from the tuned frequency, not sound
  const offset = out.reduce((x, y) => x + y, 0) / (out.length || 1);
  let max = 0;
  for (let i = 0; i < out.length; i++) { out[i] -= offset; max = Math.max(max, Math.abs(out[i])); }
  if (max > 0) for (let i = 0; i < out.length; i++) out[i] /= max;
  return { samples: out, sampleRate, offsetHz: offset };
}

function demodFM(samples, sampleRate) {
  // Analytic signal via Hilbert transform (FFT-based)
  const n = nextPow2(samples.length);
  const re = new Float64Array(n);
  const im = new Float64Array(n);
  for (let i = 0; i < samples.length; i++) re[i] = samples[i];
  fft(re, im);

  // Apply Hilbert filter: zero negative freqs, double positive freqs
  // Keep DC and Nyquist as-is
  for (let i = 1; i < n / 2; i++) {
    re[i] *= 2; im[i] *= 2;
  }
  for (let i = n / 2 + 1; i < n; i++) {
    re[i] = 0; im[i] = 0;
  }

  // Inverse FFT
  for (let i = 0; i < n; i++) im[i] = -im[i]; // conjugate for inverse
  fft(re, im);
  for (let i = 0; i < n; i++) { re[i] /= n; im[i] = -im[i] / n; }

  // Instantaneous phase and frequency
  const out = new Float64Array(samples.length);
  for (let i = 1; i < samples.length; i++) {
    const prevPhase = Math.atan2(im[i - 1], re[i - 1]);
    const currPhase = Math.atan2(im[i], re[i]);
    let diff = currPhase - prevPhase;
    // Unwrap phase
    while (diff > Math.PI) diff -= 2 * Math.PI;
    while (diff < -Math.PI) diff += 2 * Math.PI;
    out[i] = diff / (2 * Math.PI) * sampleRate;
  }
  out[0] = out[1];

  // Normalize to [-1, 1]
  let maxAbs = 0;
  for (let i = 0; i < out.length; i++) if (Math.abs(out[i]) > maxAbs) maxAbs = Math.abs(out[i]);
  if (maxAbs > 0) for (let i = 0; i < out.length; i++) out[i] /= maxAbs;

  return { samples: out, sampleRate };
}

// ======================== Info ========================

function getInfo(fileBuf, filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const info = { file: filePath, size: fileBuf.length };

  if (ext === '.wav') {
    const wav = parseWav(fileBuf);
    info.format = 'WAV';
    info.audioFormat = wav.fmt.audioFormat === 1 ? 'PCM' : wav.fmt.audioFormat === 3 ? 'IEEE Float' : `${wav.fmt.audioFormat}`;
    info.channels = wav.fmt.numChannels;
    info.sampleRate = wav.fmt.sampleRate;
    info.bitsPerSample = wav.fmt.bitsPerSample;
    info.duration = wav.duration.toFixed(3) + 's';
    info.totalSamples = wav.totalSamples;

    // FFT peak frequencies
    const samples = readSamples(fileBuf, wav);
    const { mags, freqs } = computeSpectrum(samples, wav.fmt.sampleRate);
    info.peakFrequencies = findPeaks(mags, freqs, 5).map(p => ({
      frequency: Math.round(p.freq) + ' Hz',
      magnitude: p.mag.toFixed(2),
    }));
  } else {
    // Assume raw IQ float32
    info.format = 'Raw IQ (float32 interleaved)';
    info.iqPairs = Math.floor(fileBuf.length / 8);
    info.duration = 'unknown (no sample rate in raw IQ)';
  }

  return info;
}

// ======================== Selftest ========================

function selftest() {
  let n = 0;
  function assert(cond, msg) {
    if (!cond) { console.error('FAIL: ' + msg); process.exit(1); }
    n++;
  }

  // --- Test 1: WAV parse round-trip ---
  {
    const sampleRate = 44100;
    const nSamples = 4410;
    const testSamples = new Float64Array(nSamples);
    for (let i = 0; i < nSamples; i++) testSamples[i] = Math.sin(2 * Math.PI * 440 * i / sampleRate);
    const wavBuf = buildWavBuffer(testSamples, sampleRate);
    const info = parseWav(wavBuf);
    assert(info.fmt.sampleRate === 44100, `WAV sample rate: ${info.fmt.sampleRate}`);
    assert(info.fmt.numChannels === 1, `WAV channels: ${info.fmt.numChannels}`);
    assert(info.fmt.bitsPerSample === 16, `WAV bps: ${info.fmt.bitsPerSample}`);
    assert(info.totalSamples === nSamples, `WAV samples: ${info.totalSamples}`);
    const back = readSamples(wavBuf, info);
    assert(back.length === nSamples, `Read-back length: ${back.length}`);
    // 16-bit quantization error should be < 1/32768
    assert(Math.abs(back[100] - testSamples[100]) < 0.001, 'Round-trip precision');
    console.log('  [1] WAV parse round-trip: PASS');
  }

  // --- Test 2: FFT peak detection ---
  {
    const sr = 8000;
    const nSamp = 8192;
    const re = new Float64Array(nSamp);
    const im = new Float64Array(nSamp);
    const freq = 1000; // 1 kHz tone
    for (let i = 0; i < nSamp; i++) re[i] = Math.sin(2 * Math.PI * freq * i / sr);
    fft(re, im);
    let maxMag = 0, maxBin = 0;
    for (let i = 1; i < nSamp / 2; i++) {
      const mag = Math.sqrt(re[i] * re[i] + im[i] * im[i]);
      if (mag > maxMag) { maxMag = mag; maxBin = i; }
    }
    const detectedFreq = maxBin * sr / nSamp;
    assert(Math.abs(detectedFreq - freq) < sr / nSamp, `FFT peak: expected ~${freq}, got ${detectedFreq}`);
    console.log('  [2] FFT peak detection (1kHz): PASS');
  }

  // --- Test 3: OOK decoding with synthetic signal ---
  {
    // Build a WAV with OOK-modulated carrier
    const sr = 44100;
    const carrier = 10000; // 10 kHz carrier
    const symbolDuration = 0.001; // 1ms per bit
    const samplesPerSymbol = Math.round(sr * symbolDuration);
    const pattern = '110011000101000111010111';
    const repeats = 3;
    const fullBits = pattern.repeat(repeats);
    const nSamples = fullBits.length * samplesPerSymbol + samplesPerSymbol * 4; // padding
    const samples = new Float64Array(nSamples);

    // 2 symbols of silence (leading)
    const offset = samplesPerSymbol * 2;
    for (let b = 0; b < fullBits.length; b++) {
      if (fullBits[b] === '1') {
        for (let s = 0; s < samplesPerSymbol; s++) {
          const idx = offset + b * samplesPerSymbol + s;
          samples[idx] = 0.8 * Math.sin(2 * Math.PI * carrier * idx / sr);
        }
      }
    }

    const result = decodeOOK(samples, {});
    // The decoded bit string should contain the pattern repeated
    assert(result.bitString.length > 0, `OOK decoded: empty`);
    assert(result.bitString.includes(pattern), `OOK pattern not found in: ${result.bitString.substring(0, 100)}`);

    // Check repeat detection
    if (result.repeats.length > 0) {
      assert(result.repeats[0].pattern === pattern, `OOK repeat pattern: ${result.repeats[0].pattern}`);
      assert(result.repeats[0].count >= 2, `OOK repeat count: ${result.repeats[0].count}`);
    }

    console.log('  [3] OOK decoding (synthetic carrier): PASS');
  }

  // --- Test 4: OOK with explicit rate ---
  {
    // Simple on/off pattern without carrier, direct binary.
    // Pattern must end with 1 since trailing zeros are trimmed (silence).
    const sr = 1000;
    const sps = 10; // 10 samples per symbol
    const pattern = '10111';
    const samples = new Float64Array(pattern.length * sps + 20);
    for (let b = 0; b < pattern.length; b++) {
      for (let s = 0; s < sps; s++) {
        samples[10 + b * sps + s] = pattern[b] === '1' ? 0.9 : 0;
      }
    }
    const result = decodeOOK(samples, { rate: sps });
    assert(result.bitString.includes('10111'), `OOK explicit rate: ${result.bitString}`);
    console.log('  [4] OOK with explicit rate: PASS');
  }

  // --- Test 5: AM demodulation ---
  {
    const sr = 44100;
    const dur = 0.05;
    const nSamp = Math.round(sr * dur);
    const carrierF = 10000;
    const modF = 200;
    const samples = new Float64Array(nSamp);
    for (let i = 0; i < nSamp; i++) {
      const t = i / sr;
      const mod = 1 + 0.5 * Math.sin(2 * Math.PI * modF * t);
      samples[i] = mod * Math.sin(2 * Math.PI * carrierF * t);
    }
    const result = demodAM(samples, sr, carrierF);
    assert(result.samples.length === nSamp, `AM output length: ${result.samples.length}`);
    assert(result.carrierHz === carrierF, `AM carrier: ${result.carrierHz}`);

    // The demodulated signal should be smoother (lower frequency content) than the input
    let inputZeroCrossings = 0, outputZeroCrossings = 0;
    for (let i = 1; i < nSamp; i++) {
      if ((samples[i] >= 0) !== (samples[i - 1] >= 0)) inputZeroCrossings++;
      if ((result.samples[i] >= 0) !== (result.samples[i - 1] >= 0)) outputZeroCrossings++;
    }
    assert(outputZeroCrossings < inputZeroCrossings, `AM fewer crossings: ${outputZeroCrossings} < ${inputZeroCrossings}`);
    console.log('  [5] AM demodulation: PASS');
  }

  // --- Test 6: FM demodulation ---
  {
    const sr = 44100;
    const dur = 0.02;
    const nSamp = Math.round(sr * dur);
    const centerF = 5000;
    const devHz = 1000;
    const modF = 100;
    const samples = new Float64Array(nSamp);
    let phase = 0;
    for (let i = 0; i < nSamp; i++) {
      const t = i / sr;
      const instF = centerF + devHz * Math.sin(2 * Math.PI * modF * t);
      phase += 2 * Math.PI * instF / sr;
      samples[i] = Math.sin(phase);
    }
    const result = demodFM(samples, sr);
    assert(result.samples.length === nSamp, `FM output length: ${result.samples.length}`);

    // The output should vary sinusoidally at modF; check it has non-trivial content
    let maxOut = 0;
    for (let i = 0; i < result.samples.length; i++) {
      if (Math.abs(result.samples[i]) > maxOut) maxOut = Math.abs(result.samples[i]);
    }
    assert(maxOut > 0.1, `FM output max: ${maxOut.toFixed(3)}`);
    console.log('  [6] FM demodulation: PASS');
  }

  // --- Test 7: Info mode ---
  {
    const sr = 22050;
    const freq = 1000;
    const nSamp = 2048;
    const testSamp = new Float64Array(nSamp);
    for (let i = 0; i < nSamp; i++) testSamp[i] = Math.sin(2 * Math.PI * freq * i / sr);
    const wavBuf = buildWavBuffer(testSamp, sr);
    const tmpFile = path.join(os.tmpdir(), `rf_test_${process.pid}.wav`);
    fs.writeFileSync(tmpFile, wavBuf);
    const info = getInfo(wavBuf, tmpFile);
    assert(info.format === 'WAV', `Info format: ${info.format}`);
    assert(info.sampleRate === sr, `Info sampleRate: ${info.sampleRate}`);
    assert(info.channels === 1, `Info channels: ${info.channels}`);
    assert(info.peakFrequencies.length > 0, 'Info has peak frequencies');
    // The top peak should be near 1000 Hz
    const topFreq = parseInt(info.peakFrequencies[0].frequency);
    assert(Math.abs(topFreq - freq) < sr / nSamp * 2, `Info peak freq: ${topFreq} vs ${freq}`);
    try { fs.unlinkSync(tmpFile); } catch (_) {}
    console.log('  [7] Info mode (WAV metadata + FFT): PASS');
  }

  // --- Test 8: WAV output from AM demod ---
  {
    const sr = 8000;
    const nSamp = 800;
    const samples = new Float64Array(nSamp);
    for (let i = 0; i < nSamp; i++) samples[i] = 0.5 * Math.sin(2 * Math.PI * 440 * i / sr);
    const wavOut = buildWavBuffer(samples, sr);
    assert(wavOut.toString('ascii', 0, 4) === 'RIFF', 'WAV output RIFF header');
    assert(wavOut.toString('ascii', 8, 12) === 'WAVE', 'WAV output WAVE tag');
    const parsedBack = parseWav(wavOut);
    assert(parsedBack.fmt.sampleRate === sr, `WAV output sample rate: ${parsedBack.fmt.sampleRate}`);
    assert(parsedBack.totalSamples === nSamp, `WAV output samples: ${parsedBack.totalSamples}`);
    console.log('  [8] WAV output build + verify: PASS');
  }

  // --- Test 9: findRepeats ---
  {
    const r1 = findRepeats('101101101');
    assert(r1.length > 0, 'Repeats found for 101*3');
    assert(r1[0].pattern === '101', `Repeat pattern: ${r1[0].pattern}`);
    assert(r1[0].count === 3, `Repeat count: ${r1[0].count}`);

    const r2 = findRepeats('abcabc');
    assert(r2.length > 0 && r2[0].pattern === 'abc', `Repeat abc: ${r2[0] && r2[0].pattern}`);

    const r3 = findRepeats('');
    assert(r3.length === 0, 'Empty string: no repeats');

    console.log('  [9] findRepeats: PASS');
  }

  // --- Test 10: nextPow2 ---
  {
    assert(nextPow2(1) === 1, `p2(1)=${nextPow2(1)}`);
    assert(nextPow2(3) === 4, `p2(3)=${nextPow2(3)}`);
    assert(nextPow2(1024) === 1024, `p2(1024)=${nextPow2(1024)}`);
    assert(nextPow2(1025) === 2048, `p2(1025)=${nextPow2(1025)}`);
    console.log('  [10] nextPow2: PASS');
  }

  // --- Test 11: OOK full WAV round-trip (write WAV, read back, decode) ---
  {
    const sr = 44100;
    const carrier = 8000;
    const sps = 44; // ~1ms per symbol
    const pattern = '1100110001';
    const nSamp = pattern.length * sps + sps * 4;
    const samples = new Float64Array(nSamp);
    const offset = sps * 2;
    for (let b = 0; b < pattern.length; b++) {
      if (pattern[b] === '1') {
        for (let s = 0; s < sps; s++) {
          const idx = offset + b * sps + s;
          samples[idx] = 0.8 * Math.sin(2 * Math.PI * carrier * idx / sr);
        }
      }
    }
    const wavBuf = buildWavBuffer(samples, sr);
    const wavInfo = parseWav(wavBuf);
    const readBack = readSamples(wavBuf, wavInfo);
    const decoded = decodeOOK(readBack, {});
    assert(decoded.bitString.includes(pattern), `WAV OOK round-trip: pattern "${pattern}" in "${decoded.bitString.substring(0, 60)}"`);
    console.log('  [11] OOK full WAV round-trip: PASS');
  }

  // 24-bit samples, and I/Q data: angle for FM, magnitude for AM and OOK
  {
    const w = buildWavBuffer(new Float64Array([0.5, -0.25]), 8000), wav24 = Buffer.concat([w.subarray(0, 44), Buffer.from([0, 0, 0x40, 0, 0, 0xe0])]);
    wav24.writeUInt16LE(24, 34); wav24.writeUInt16LE(3, 32); wav24.writeUInt32LE(6, 40);
    const got = readSamples(wav24, parseWav(wav24));
    assert(got.length === 2 && got[0] === 0.5 && got[1] === -0.25, '24-bit samples: ' + got);
    const rate = 48000, iq = []; let phase = 0;
    for (let i = 0; i < 4800; i++) { phase += 2 * Math.PI * (2000 + 3000 * Math.sin(2 * Math.PI * 440 * i / rate)) / rate; iq.push({ re: Math.cos(phase), im: Math.sin(phase) }); }
    const fm = demodFMIQ(iq, rate);
    let worst = 0; for (let i = 1; i < 4800; i++) worst = Math.max(worst, Math.abs(fm.samples[i] - Math.sin(2 * Math.PI * 440 * i / rate)));
    assert(worst < 0.01 && Math.abs(fm.offsetHz - 2000) < 5, 'FM from I/Q: ' + worst + ' ' + fm.offsetHz);
    const bits = '1101001', on = Float64Array.from([...('00' + bits + '00')].flatMap((b) => Array(100).fill(+b)));
    assert(decodeOOK(on, { envelope: true }).bitString === bits, 'OOK from the magnitude');
    const tone = Float64Array.from({ length: 4800 }, (_, i) => 1 + 0.5 * Math.sin(2 * Math.PI * 440 * i / rate));
    assert(Math.abs(demodAM(tone, rate, null, true).samples[100] - Math.sin(2 * Math.PI * 440 * 100 / rate)) < 0.01, 'AM from the magnitude');
  }

  console.log(`\nSELFTEST OK (${n} assertions passed)`);
}

// ======================== CLI ========================

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    console.log(USAGE);
    process.exit(0);
  }
  if (args.includes('--selftest')) { selftest(); process.exit(0); }

  const getArg = (flag) => { const i = args.indexOf(flag); return i >= 0 && args[i + 1] ? args[i + 1] : null; };
  const getNum = (flag) => { const v = getArg(flag); return v !== null ? Number(v) : null; };

  const inputFile = getArg('--ook') || getArg('--am') || getArg('--fm') || getArg('--info');
  if (!inputFile) {
    console.error('Error: specify a mode (--ook/--am/--fm/--info) and an input file.');
    process.exit(1);
  }
  if (!fs.existsSync(inputFile)) {
    console.error(`File not found: ${inputFile}`);
    process.exit(1);
  }

  const buf = fs.readFileSync(inputFile);
  const isWav = buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WAVE';
  const outputFile = getArg('--output');

  if (args.includes('--info')) {
    const info = getInfo(buf, inputFile);
    console.log(JSON.stringify(info, null, 2));
    process.exit(0);
  }

  let samples, sampleRate, iq = null;
  if (isWav) {
    const wavInfo = parseWav(buf);
    sampleRate = wavInfo.fmt.sampleRate;
    samples = readSamples(buf, wavInfo);
  } else {
    // Raw IQ: the magnitude carries OOK and AM, the angle FM
    iq = readIQ(buf);
    if (!iq.length) { console.error('NOT ANALYZED: no I/Q samples in the file'); process.exit(2); }
    sampleRate = getNum('--rate') || 2048000; // default 2.048 MHz (common SDR rate)
    samples = new Float64Array(iq.length);
    for (let i = 0; i < iq.length; i++) {
      samples[i] = Math.sqrt(iq[i].re * iq[i].re + iq[i].im * iq[i].im);
    }
  }

  if (getArg('--ook') !== null) {
    const result = decodeOOK(samples, {
      envelope: iq !== null,
      threshold: getNum('--threshold'),
      rate: getNum('--rate'),
    });

    if (args.includes('--raw')) {
      console.log(result.bitString);
    } else {
      console.log(`Decoded ${result.bitString.length} bits (${result.samplesPerSymbol} samples/symbol, threshold=${result.threshold.toFixed(4)})`);
      if (result.repeats.length > 0) {
        const r = result.repeats[0];
        console.log(`Repeating pattern: ${r.pattern} (${r.pattern.length} bits, ${r.count} repeats, ${(r.coverage * 100).toFixed(1)}% coverage)`);
      }
      console.log(`Bits: ${result.bitString}`);
    }
  } else if (getArg('--am') !== null) {
    const result = demodAM(samples, sampleRate, getNum('--carrier'), iq !== null);
    console.log(`AM demodulated: ${result.samples.length} samples, carrier=${Math.round(result.carrierHz)} Hz`);
    if (outputFile) {
      const wavOut = buildWavBuffer(result.samples, sampleRate);
      fs.writeFileSync(outputFile, wavOut);
      console.log(`Written to: ${outputFile}`);
    }
  } else if (getArg('--fm') !== null) {
    const result = iq ? demodFMIQ(iq, sampleRate) : demodFM(samples, sampleRate);
    console.log(`FM demodulated: ${result.samples.length} samples`);
    if (outputFile) {
      const wavOut = buildWavBuffer(result.samples, sampleRate);
      fs.writeFileSync(outputFile, wavOut);
      console.log(`Written to: ${outputFile}`);
    }
  }
}

if (require.main === module) main();

module.exports = {
  parseWav, readSamples, readIQ, buildWavBuffer,
  fft, nextPow2, computeSpectrum, findPeaks,
  decodeOOK, findRepeats, demodAM, demodFM, demodFMIQ, getInfo,
};
