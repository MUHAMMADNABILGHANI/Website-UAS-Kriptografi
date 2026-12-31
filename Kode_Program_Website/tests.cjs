const assert = require('node:assert/strict');
const C = require('./cipher.js');

// Vigenere: contoh klasik dan round-trip.
assert.equal(C.vigenereEncrypt('HELLO', 'KEY'), 'RIJVS');
assert.equal(C.vigenereDecrypt('RIJVS', 'KEY'), 'HELLO');
assert.equal(C.vigenereDecrypt(C.vigenereEncrypt('ATTACKATDAWN', 'LEMON'), 'LEMON'), 'ATTACKATDAWN');

// Auto-Key Vigenere: round-trip dengan plaintext yang lebih panjang dari kunci.
const autoCipher = C.autoKeyEncrypt('HELLOWORLD', 'KEY');
assert.equal(C.autoKeyDecrypt(autoCipher, 'KEY'), 'HELLOWORLD');

// Extended Vigenere: termasuk byte 0 dan 255.
const bytes = Uint8Array.from([0, 1, 65, 127, 128, 255]);
const byteKey = Uint8Array.from([7, 19, 240]);
assert.deepEqual(C.extendedVigenereDecrypt(C.extendedVigenereEncrypt(bytes, byteKey), byteKey), bytes);

// Playfair: round-trip dasar; plaintext diproses dengan aturan I/J dan filler.
const playfairCipher = C.playfairEncrypt('HIDETHEGOLDINTHETREESTUMP', 'PLAYFAIR EXAMPLE');
const playfairRaw = C.playfairDecrypt(playfairCipher, 'PLAYFAIR EXAMPLE');
assert.equal(C.removePlayfairFillers(playfairRaw), 'HIDETHEGOLDINTHETREESTUMP');

// Affine: contoh parameter a=5, b=8 serta validasi kunci.
assert.equal(C.affineEncrypt('AFFINECIPHER', 5, 8), 'IHHWVCSWFRCP');
assert.equal(C.affineDecrypt('IHHWVCSWFRCP', 5, 8), 'AFFINECIPHER');
assert.throws(() => C.affineEncrypt('HELLO', 2, 8), /relatif prima/);

// Hill: matriks contoh 2x2, round-trip, dan penolakan matriks tidak invertible.
const hillMatrix = [[3, 3], [2, 5]];
const hillCipher = C.hillEncrypt('HELP', hillMatrix);
assert.equal(C.hillDecrypt(hillCipher, hillMatrix), 'HELP');
assert.throws(() => C.hillDecrypt('TEST', [[2, 4], [2, 4]]), /tidak dapat diinvers/);

console.log('Semua pengujian cipher berhasil: 6 algoritma, validasi kunci, dan round-trip.');
