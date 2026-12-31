/*
 * CipherCore - Implementasi enam algoritma kriptografi klasik.
 * Semua fungsi memvalidasi input agar kesalahan kunci dapat dijelaskan oleh GUI.
 */
(function (root) {
  'use strict';

  const ALPHABET_SIZE = 26;
  const PLAYFAIR_ALPHABET = 'ABCDEFGHIKLMNOPQRSTUVWXYZ';

  /** Mengubah nilai menjadi rentang modulo positif. */
  function mod(value, modulus) {
    return ((value % modulus) + modulus) % modulus;
  }

  /** Menghitung FPB dua bilangan bulat. */
  function gcd(a, b) {
    a = Math.abs(a);
    b = Math.abs(b);
    while (b !== 0) {
      const temp = b;
      b = a % b;
      a = temp;
    }
    return a;
  }

  /** Mencari invers perkalian menggunakan algoritma Euclidean diperluas. */
  function modularInverse(value, modulus) {
    let oldR = mod(value, modulus);
    let r = modulus;
    let oldS = 1;
    let s = 0;

    while (r !== 0) {
      const quotient = Math.floor(oldR / r);
      [oldR, r] = [r, oldR - quotient * r];
      [oldS, s] = [s, oldS - quotient * s];
    }

    if (oldR !== 1) {
      throw new Error(`Nilai ${value} tidak memiliki invers modulo ${modulus}.`);
    }
    return mod(oldS, modulus);
  }

  /** Menormalisasi teks menjadi huruf A-Z saja. */
  function cleanLetters(value) {
    return String(value).toUpperCase().replace(/[^A-Z]/g, '');
  }

  /** Mengubah huruf A-Z menjadi angka 0-25. */
  function letterToNumber(letter) {
    return letter.charCodeAt(0) - 65;
  }

  /** Mengubah angka 0-25 menjadi huruf A-Z. */
  function numberToLetter(number) {
    return String.fromCharCode(mod(number, ALPHABET_SIZE) + 65);
  }

  /** Memvalidasi dan mengubah kata kunci alfabet menjadi angka. */
  function getLetterKey(key) {
    const normalized = cleanLetters(key);
    if (!normalized) {
      throw new Error('Kunci harus memiliki minimal satu huruf A-Z.');
    }
    return Array.from(normalized, letterToNumber);
  }

  /** Mengenkripsi menggunakan Vigenere Cipher standar. */
  function vigenereEncrypt(plaintext, key) {
    const text = cleanLetters(plaintext);
    const keyValues = getLetterKey(key);
    return Array.from(text, (letter, index) =>
      numberToLetter(letterToNumber(letter) + keyValues[index % keyValues.length])
    ).join('');
  }

  /** Mendekripsi menggunakan Vigenere Cipher standar. */
  function vigenereDecrypt(ciphertext, key) {
    const text = cleanLetters(ciphertext);
    const keyValues = getLetterKey(key);
    return Array.from(text, (letter, index) =>
      numberToLetter(letterToNumber(letter) - keyValues[index % keyValues.length])
    ).join('');
  }

  /** Mengenkripsi dengan Auto-Key Vigenere: kunci awal dilanjutkan plaintext. */
  function autoKeyEncrypt(plaintext, key) {
    const text = cleanLetters(plaintext);
    const keyValues = getLetterKey(key);
    return Array.from(text, (letter, index) => {
      const keyValue = index < keyValues.length
        ? keyValues[index]
        : letterToNumber(text[index - keyValues.length]);
      return numberToLetter(letterToNumber(letter) + keyValue);
    }).join('');
  }

  /** Mendekripsi Auto-Key Vigenere dengan plaintext hasil pemulihan sebagai kunci lanjutan. */
  function autoKeyDecrypt(ciphertext, key) {
    const text = cleanLetters(ciphertext);
    const keyValues = getLetterKey(key);
    const recovered = [];

    for (let index = 0; index < text.length; index += 1) {
      const keyValue = index < keyValues.length
        ? keyValues[index]
        : letterToNumber(recovered[index - keyValues.length]);
      recovered.push(numberToLetter(letterToNumber(text[index]) - keyValue));
    }
    return recovered.join('');
  }

  /** Mengenkripsi byte dengan Extended Vigenere Cipher. */
  function extendedVigenereEncrypt(plainBytes, keyBytes) {
    if (!(plainBytes instanceof Uint8Array) || !(keyBytes instanceof Uint8Array)) {
      throw new Error('Data dan kunci Extended Vigenere harus berupa byte.');
    }
    if (keyBytes.length === 0) {
      throw new Error('Kunci Extended Vigenere tidak boleh kosong.');
    }
    return Uint8Array.from(plainBytes, (value, index) =>
      (value + keyBytes[index % keyBytes.length]) & 0xff
    );
  }

  /** Mendekripsi byte dengan Extended Vigenere Cipher. */
  function extendedVigenereDecrypt(cipherBytes, keyBytes) {
    if (!(cipherBytes instanceof Uint8Array) || !(keyBytes instanceof Uint8Array)) {
      throw new Error('Data dan kunci Extended Vigenere harus berupa byte.');
    }
    if (keyBytes.length === 0) {
      throw new Error('Kunci Extended Vigenere tidak boleh kosong.');
    }
    return Uint8Array.from(cipherBytes, (value, index) =>
      (value - keyBytes[index % keyBytes.length] + 256) & 0xff
    );
  }

  /** Membentuk matriks Playfair 5x5 dari kata kunci. */
  function createPlayfairSquare(key) {
    const normalizedKey = cleanLetters(key).replace(/J/g, 'I');
    if (!normalizedKey) {
      throw new Error('Kunci Playfair harus memiliki minimal satu huruf A-Z.');
    }

    const ordered = [];
    const seen = new Set();
    for (const letter of normalizedKey + PLAYFAIR_ALPHABET) {
      if (!seen.has(letter)) {
        seen.add(letter);
        ordered.push(letter);
      }
    }
    return Array.from({ length: 5 }, (_, row) => ordered.slice(row * 5, row * 5 + 5));
  }

  /** Mencari posisi sebuah huruf dalam matriks Playfair. */
  function findPlayfairPosition(square, letter) {
    const target = letter === 'J' ? 'I' : letter;
    for (let row = 0; row < 5; row += 1) {
      const column = square[row].indexOf(target);
      if (column !== -1) return { row, column };
    }
    throw new Error(`Huruf ${letter} tidak ditemukan dalam matriks Playfair.`);
  }

  /** Menyiapkan pasangan huruf Playfair dan menyisipkan huruf pengisi bila diperlukan. */
  function preparePlayfairPairs(plaintext) {
    const text = cleanLetters(plaintext).replace(/J/g, 'I');
    const pairs = [];
    let index = 0;

    while (index < text.length) {
      const first = text[index];
      const second = text[index + 1];
      if (!second) {
        pairs.push([first, first === 'X' ? 'Q' : 'X']);
        index += 1;
      } else if (first === second) {
        pairs.push([first, first === 'X' ? 'Q' : 'X']);
        index += 1;
      } else {
        pairs.push([first, second]);
        index += 2;
      }
    }
    return pairs;
  }

  /** Mengenkripsi pasangan huruf dengan aturan baris, kolom, dan persegi Playfair. */
  function playfairEncrypt(plaintext, key) {
    const square = createPlayfairSquare(key);
    const pairs = preparePlayfairPairs(plaintext);
    const output = [];

    for (const [first, second] of pairs) {
      const a = findPlayfairPosition(square, first);
      const b = findPlayfairPosition(square, second);
      if (a.row === b.row) {
        output.push(square[a.row][(a.column + 1) % 5]);
        output.push(square[b.row][(b.column + 1) % 5]);
      } else if (a.column === b.column) {
        output.push(square[(a.row + 1) % 5][a.column]);
        output.push(square[(b.row + 1) % 5][b.column]);
      } else {
        output.push(square[a.row][b.column]);
        output.push(square[b.row][a.column]);
      }
    }
    return output.join('');
  }

  /** Mendekripsi pasangan huruf Playfair tanpa menghapus huruf pengisi secara otomatis. */
  function playfairDecrypt(ciphertext, key) {
    const text = cleanLetters(ciphertext).replace(/J/g, 'I');
    if (text.length % 2 !== 0) {
      throw new Error('Cipherteks Playfair harus memiliki jumlah huruf genap.');
    }
    const square = createPlayfairSquare(key);
    const output = [];

    for (let index = 0; index < text.length; index += 2) {
      const a = findPlayfairPosition(square, text[index]);
      const b = findPlayfairPosition(square, text[index + 1]);
      if (a.row === b.row) {
        output.push(square[a.row][mod(a.column - 1, 5)]);
        output.push(square[b.row][mod(b.column - 1, 5)]);
      } else if (a.column === b.column) {
        output.push(square[mod(a.row - 1, 5)][a.column]);
        output.push(square[mod(b.row - 1, 5)][b.column]);
      } else {
        output.push(square[a.row][b.column]);
        output.push(square[b.row][a.column]);
      }
    }
    return output.join('');
  }

  /** Menghapus filler Playfair berdasarkan pola umum; hasilnya bersifat heuristik. */
  function removePlayfairFillers(rawText) {
    const chars = Array.from(rawText);
    const cleaned = [];
    for (let index = 0; index < chars.length; index += 1) {
      const isMiddleFiller = (chars[index] === 'X' || chars[index] === 'Q')
        && index > 0
        && index < chars.length - 1
        && chars[index - 1] === chars[index + 1];
      const isTrailingFiller = index === chars.length - 1 && (chars[index] === 'X' || chars[index] === 'Q');
      if (!isMiddleFiller && !isTrailingFiller) cleaned.push(chars[index]);
    }
    return cleaned.join('');
  }

  /** Mengenkripsi menggunakan Affine Cipher. */
  function affineEncrypt(plaintext, a, b) {
    const text = cleanLetters(plaintext);
    const multiplier = Number(a);
    const shift = Number(b);
    if (!Number.isInteger(multiplier) || !Number.isInteger(shift)) {
      throw new Error('Kunci Affine a dan b harus berupa bilangan bulat.');
    }
    if (gcd(multiplier, ALPHABET_SIZE) !== 1) {
      throw new Error('Kunci Affine a harus relatif prima terhadap 26 (contoh: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25).');
    }
    return Array.from(text, (letter) =>
      numberToLetter(multiplier * letterToNumber(letter) + shift)
    ).join('');
  }

  /** Mendekripsi menggunakan Affine Cipher. */
  function affineDecrypt(ciphertext, a, b) {
    const text = cleanLetters(ciphertext);
    const multiplier = Number(a);
    const shift = Number(b);
    if (!Number.isInteger(multiplier) || !Number.isInteger(shift)) {
      throw new Error('Kunci Affine a dan b harus berupa bilangan bulat.');
    }
    if (gcd(multiplier, ALPHABET_SIZE) !== 1) {
      throw new Error('Kunci Affine a harus relatif prima terhadap 26.');
    }
    const inverse = modularInverse(multiplier, ALPHABET_SIZE);
    return Array.from(text, (letter) =>
      numberToLetter(inverse * (letterToNumber(letter) - shift))
    ).join('');
  }

  /** Menghitung determinan matriks persegi dengan ekspansi kofaktor. */
  function determinant(matrix) {
    const size = matrix.length;
    if (size === 1) return matrix[0][0];
    if (size === 2) return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0];

    let result = 0;
    for (let column = 0; column < size; column += 1) {
      const minor = matrix.slice(1).map((row) => row.filter((_, index) => index !== column));
      result += (column % 2 === 0 ? 1 : -1) * matrix[0][column] * determinant(minor);
    }
    return result;
  }

  /** Membentuk matriks minor dengan menghapus satu baris dan satu kolom. */
  function matrixMinor(matrix, excludedRow, excludedColumn) {
    return matrix
      .filter((_, row) => row !== excludedRow)
      .map((row) => row.filter((_, column) => column !== excludedColumn));
  }

  /** Menghitung invers matriks modulo 26 menggunakan matriks adjoin. */
  function invertMatrixMod26(matrix) {
    const size = matrix.length;
    const det = determinant(matrix);
    if (gcd(det, 26) !== 1) {
      throw new Error(`Matriks Hill tidak dapat diinvers modulo 26 (determinan ${mod(det, 26)} tidak relatif prima terhadap 26).`);
    }
    const inverseDet = modularInverse(det, 26);
    const cofactors = matrix.map((row, rowIndex) => row.map((_, columnIndex) => {
      const minorDet = size === 1 ? 1 : determinant(matrixMinor(matrix, rowIndex, columnIndex));
      return ((rowIndex + columnIndex) % 2 === 0 ? 1 : -1) * minorDet;
    }));

    const adjugate = Array.from({ length: size }, (_, row) =>
      Array.from({ length: size }, (_, column) => mod(cofactors[column][row] * inverseDet, 26))
    );
    return adjugate;
  }

  /** Memvalidasi teks angka dan membentuk matriks kunci Hill. */
  function parseHillKey(value) {
    const tokens = String(value).trim().split(/[\s,;]+/).filter(Boolean);
    const numbers = tokens.map((token) => {
      if (!/^-?\d+$/.test(token)) {
        throw new Error('Kunci Hill harus berupa angka yang dipisahkan koma atau spasi.');
      }
      return mod(Number(token), 26);
    });
    const size = Math.sqrt(numbers.length);
    if (!Number.isInteger(size) || size < 2 || size > 4) {
      throw new Error('Jumlah elemen kunci Hill harus membentuk matriks persegi 2×2 sampai 4×4.');
    }
    return Array.from({ length: size }, (_, row) => numbers.slice(row * size, (row + 1) * size));
  }

  /** Mengolah blok huruf dengan matriks Hill, baik enkripsi maupun dekripsi. */
  function hillTransform(input, matrix, shouldPad) {
    const size = matrix.length;
    let text = cleanLetters(input);
    if (shouldPad && text.length % size !== 0) {
      text += 'X'.repeat(size - (text.length % size));
    }
    if (text.length % size !== 0) {
      throw new Error(`Jumlah huruf harus kelipatan ${size} untuk proses Hill ini.`);
    }

    const output = [];
    for (let offset = 0; offset < text.length; offset += size) {
      const block = Array.from(text.slice(offset, offset + size), letterToNumber);
      for (let row = 0; row < size; row += 1) {
        let sum = 0;
        for (let column = 0; column < size; column += 1) {
          sum += matrix[row][column] * block[column];
        }
        output.push(numberToLetter(sum));
      }
    }
    return output.join('');
  }

  /** Mengenkripsi menggunakan Hill Cipher. */
  function hillEncrypt(plaintext, key) {
    const matrix = Array.isArray(key) ? key : parseHillKey(key);
    return hillTransform(plaintext, matrix, true);
  }

  /** Mendekripsi menggunakan Hill Cipher. */
  function hillDecrypt(ciphertext, key) {
    const matrix = Array.isArray(key) ? key : parseHillKey(key);
    const inverse = invertMatrixMod26(matrix);
    return hillTransform(ciphertext, inverse, false);
  }

  /** Mengonversi string kunci menjadi byte UTF-8 untuk Extended Vigenere. */
  function keyToBytes(key) {
    const bytes = new TextEncoder().encode(String(key));
    if (bytes.length === 0) throw new Error('Kunci tidak boleh kosong.');
    return bytes;
  }

  const api = {
    mod,
    gcd,
    modularInverse,
    cleanLetters,
    vigenereEncrypt,
    vigenereDecrypt,
    autoKeyEncrypt,
    autoKeyDecrypt,
    extendedVigenereEncrypt,
    extendedVigenereDecrypt,
    keyToBytes,
    createPlayfairSquare,
    playfairEncrypt,
    playfairDecrypt,
    removePlayfairFillers,
    affineEncrypt,
    affineDecrypt,
    determinant,
    parseHillKey,
    invertMatrixMod26,
    hillEncrypt,
    hillDecrypt,
  };

  root.CipherCore = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
