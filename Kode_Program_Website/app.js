/* Pengendali antarmuka CipherLab. */
(() => {
  'use strict';

  const core = window.CipherCore;
  const $ = (selector) => document.querySelector(selector);
  const $$ = (selector) => Array.from(document.querySelectorAll(selector));

  const algorithms = {
    vigenere: {
      title: 'Vigenere Cipher', symbol: 'V', type: '26 HURUF ALFABET',
      description: 'Substitusi polialfabetik menggunakan kata kunci yang diulang sepanjang plaintext.',
      keyHint: 'Kata kunci dinormalisasi menjadi huruf A-Z dan diulang selama proses.',
    },
    autokey: {
      title: 'Auto-Key Vigenere Cipher', symbol: 'A', type: '26 HURUF ALFABET',
      description: 'Varian Vigenere yang melanjutkan kunci awal dengan plaintext.',
      keyHint: 'Kunci awal dinormalisasi menjadi A-Z. Sisa keystream berasal dari plaintext.',
    },
    extended: {
      title: 'Extended Vigenere Cipher', symbol: '256', type: '256 BYTE / BINARY',
      description: 'Vigenere yang bekerja pada seluruh byte 0–255, termasuk data file biner.',
      keyHint: 'Kunci teks diubah menjadi byte UTF-8 dan diulang sepanjang data.',
    },
    playfair: {
      title: 'Playfair Cipher', symbol: 'P', type: '26 HURUF / KOTAK 5×5',
      description: 'Substitusi digraf menggunakan matriks 5×5; huruf I dan J digabung.',
      keyHint: 'Kunci membentuk matriks 5×5. Huruf J diperlakukan sebagai I.',
    },
    affine: {
      title: 'Affine Cipher', symbol: 'F', type: '26 HURUF ALFABET',
      description: 'Substitusi matematis dengan parameter a dan b pada modulo 26.',
      keyHint: 'Pilih nilai a yang relatif prima terhadap 26 dan nilai b berupa bilangan bulat.',
    },
    hill: {
      title: 'Hill Cipher', symbol: 'H', type: '26 HURUF / MATRIKS',
      description: 'Substitusi berbasis perkalian matriks dengan aritmetika modulo 26.',
      keyHint: 'Matriks kunci wajib persegi dan memiliki invers modulo 26.',
    },
  };

  let selectedAlgorithm = 'vigenere';
  let inputMode = 'text';
  let selectedFile = null;
  let currentResult = null;
  let currentOperation = 'encrypt';

  /** Menampilkan pesan kesalahan pada area form. */
  function showError(message) {
    const error = $('#errorMessage');
    error.textContent = message;
    error.classList.remove('hidden');
  }

  /** Menghapus pesan kesalahan sebelumnya. */
  function clearError() {
    $('#errorMessage').textContent = '';
    $('#errorMessage').classList.add('hidden');
  }

  /** Memperbarui informasi algoritma dan kontrol kuncinya. */
  function selectAlgorithm(name) {
    selectedAlgorithm = name;
    const info = algorithms[name];
    $$('.nav-item').forEach((button) => button.classList.toggle('active', button.dataset.algorithm === name));
    $('#algorithmSymbol').textContent = info.symbol;
    $('#algorithmTitle').textContent = info.title;
    $('#algorithmDescription').textContent = info.description;
    $('#algorithmType').textContent = info.type;
    $('#keyHint').textContent = info.keyHint;

    $('#textKeyGroup').classList.toggle('hidden', name === 'affine' || name === 'hill');
    $('#affineKeyGroup').classList.toggle('hidden', name !== 'affine');
    $('#hillKeyGroup').classList.toggle('hidden', name !== 'hill');
    $('#fillerOptionRow').classList.toggle('hidden', name !== 'playfair');
    $('#hillPaddingOptionRow').classList.toggle('hidden', name !== 'hill');
    $('#inputFootnote').textContent = name === 'extended'
      ? 'Seluruh byte input diproses, termasuk angka, simbol, dan data biner.'
      : 'Hanya karakter alfabet A-Z yang diproses; karakter lain diabaikan.';
    $('#fileFootnote').textContent = name === 'extended'
      ? 'Seluruh byte file diproses. Hasil dekripsi dapat dikembalikan sebagai file biner.'
      : 'Hanya byte yang mewakili huruf ASCII A-Z yang diproses; byte lain diabaikan.';
    clearResult();
    clearError();
  }

  /** Mengganti sumber input antara teks langsung dan file. */
  function setInputMode(mode) {
    inputMode = mode;
    $$('.segment').forEach((button) => button.classList.toggle('active', button.dataset.inputMode === mode));
    $('#textInputPanel').classList.toggle('hidden', mode !== 'text');
    $('#fileInputPanel').classList.toggle('hidden', mode !== 'file');
    clearResult();
    clearError();
  }

  /** Memperbarui informasi jumlah karakter pada textarea. */
  function updateInputCounter() {
    const value = $('#messageInput').value;
    $('#inputCounter').textContent = `${value.length.toLocaleString('id-ID')} karakter`;
  }

  /** Membaca input aktif menjadi Uint8Array. */
  async function readInputBytes() {
    if (inputMode === 'file') {
      if (!selectedFile) throw new Error('Pilih file terlebih dahulu.');
      return new Uint8Array(await selectedFile.arrayBuffer());
    }
    return new TextEncoder().encode($('#messageInput').value);
  }

  /** Membentuk objek konfigurasi kunci sesuai algoritma yang dipilih. */
  function readKeyConfig() {
    if (selectedAlgorithm === 'affine') {
      return { a: $('#affineA').value, b: $('#affineB').value };
    }
    if (selectedAlgorithm === 'hill') {
      return { matrix: core.parseHillKey($('#hillKey').value) };
    }
    if (selectedAlgorithm === 'extended') {
      return { bytes: core.keyToBytes($('#textKey').value) };
    }
    return { text: $('#textKey').value };
  }

  /** Menjalankan fungsi cipher alfabet terhadap byte huruf A-Z. */
  function processAlphabetCipher(inputBytes, operation, keyConfig) {
    const letters = Array.from(inputBytes)
      .filter((value) => (value >= 65 && value <= 90) || (value >= 97 && value <= 122))
      .map((value) => String.fromCharCode(value).toUpperCase())
      .join('');

    switch (selectedAlgorithm) {
      case 'vigenere':
        return operation === 'encrypt'
          ? core.vigenereEncrypt(letters, keyConfig.text)
          : core.vigenereDecrypt(letters, keyConfig.text);
      case 'autokey':
        return operation === 'encrypt'
          ? core.autoKeyEncrypt(letters, keyConfig.text)
          : core.autoKeyDecrypt(letters, keyConfig.text);
      case 'playfair': {
        const transformed = operation === 'encrypt'
          ? core.playfairEncrypt(letters, keyConfig.text)
          : core.playfairDecrypt(letters, keyConfig.text);
        return operation === 'decrypt' && $('#removeFillers').checked
          ? core.removePlayfairFillers(transformed)
          : transformed;
      }
      case 'affine':
        return operation === 'encrypt'
          ? core.affineEncrypt(letters, keyConfig.a, keyConfig.b)
          : core.affineDecrypt(letters, keyConfig.a, keyConfig.b);
      case 'hill': {
        const transformed = operation === 'encrypt'
          ? core.hillEncrypt(letters, keyConfig.matrix)
          : core.hillDecrypt(letters, keyConfig.matrix);
        if (operation === 'decrypt' && $('#removeHillPadding').checked) return transformed.replace(/X+$/, '');
        return transformed;
      }
      default:
        throw new Error('Algoritma tidak dikenal.');
    }
  }

  /** Menjalankan Extended Vigenere terhadap seluruh byte input. */
  function processExtendedCipher(inputBytes, operation, keyConfig) {
    return operation === 'encrypt'
      ? core.extendedVigenereEncrypt(inputBytes, keyConfig.bytes)
      : core.extendedVigenereDecrypt(inputBytes, keyConfig.bytes);
  }

  /** Mengubah byte ke tampilan heksadesimal untuk inspeksi data. */
  function bytesToHex(bytes, maximum = 512) {
    const visible = Array.from(bytes.slice(0, maximum), (value) => value.toString(16).padStart(2, '0').toUpperCase());
    const groups = [];
    for (let index = 0; index < visible.length; index += 16) groups.push(visible.slice(index, index + 16).join(' '));
    const suffix = bytes.length > maximum ? `\n... ${bytes.length - maximum} byte lainnya tidak ditampilkan.` : '';
    return groups.join('\n') + suffix;
  }

  /** Menghasilkan pratinjau teks yang aman untuk byte non-UTF-8. */
  function bytesToPreview(bytes) {
    const decoded = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    return decoded.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '�');
  }

  /** Menampilkan hasil enkripsi atau dekripsi pada panel output. */
  function renderResult(result, operation) {
    currentResult = result;
    currentOperation = operation;
    $('#resultPlaceholder').classList.add('hidden');
    $('#resultContent').classList.remove('hidden');
    $('#resultStatus').classList.add('ready');
    $('#resultStatus').innerHTML = '<span></span> HASIL TERSEDIA';
    $('#resultMode').textContent = operation === 'encrypt' ? 'HASIL ENKRIPSI' : 'HASIL DEKRIPSI';
    $('#resultNotice').classList.add('hidden');

    if (result.kind === 'bytes') {
      $('#resultLength').textContent = `${result.data.length.toLocaleString('id-ID')} BYTE`;
      $('#resultText').textContent = 'Data byte berhasil diproses. Lihat pratinjau hexadecimal dan teks UTF-8 di bawah, atau unduh untuk memperoleh file lengkap.';
      $('#extendedPreview').classList.remove('hidden');
      $('#hexPreview').textContent = bytesToHex(result.data);
      $('#utf8Preview').textContent = bytesToPreview(result.data).slice(0, 1200) || '(Tidak ada teks yang dapat ditampilkan.)';
    } else {
      $('#resultLength').textContent = `${result.data.length.toLocaleString('id-ID')} HURUF`;
      $('#resultText').textContent = result.data || '(Hasil kosong karena tidak ada huruf A-Z pada input.)';
      $('#extendedPreview').classList.add('hidden');
    }

    if (selectedAlgorithm === 'playfair' && operation === 'decrypt' && $('#removeFillers').checked) {
      showNotice('Penghapusan X/Q adalah heuristik. Huruf X atau Q asli pada posisi tertentu mungkin ikut terhapus; periksa hasil terhadap plaintext awal.');
    }
    if (selectedAlgorithm === 'hill' && operation === 'decrypt' && $('#removeHillPadding').checked) {
      showNotice('Padding X di akhir hasil dihapus secara otomatis. Jika plaintext asli memang berakhir dengan X, nonaktifkan opsi padding dan dekripsi ulang.');
    }
    $('#copyButton').disabled = result.kind === 'bytes';
  }

  /** Menampilkan catatan khusus tentang karakter pengisi atau padding. */
  function showNotice(message) {
    $('#resultNotice').textContent = message;
    $('#resultNotice').classList.remove('hidden');
  }

  /** Mengembalikan panel output ke kondisi awal. */
  function clearResult() {
    currentResult = null;
    $('#resultPlaceholder').classList.remove('hidden');
    $('#resultContent').classList.add('hidden');
    $('#extendedPreview').classList.add('hidden');
    $('#resultStatus').classList.remove('ready');
    $('#resultStatus').innerHTML = '<span></span> MENUNGGU INPUT';
  }

  /** Menjalankan enkripsi atau dekripsi berdasarkan form yang aktif. */
  async function runCipher(operation) {
    clearError();
    try {
      const inputBytes = await readInputBytes();
      const keyConfig = readKeyConfig();
      let result;
      if (selectedAlgorithm === 'extended') {
        result = { kind: 'bytes', data: processExtendedCipher(inputBytes, operation, keyConfig) };
      } else {
        const outputText = processAlphabetCipher(inputBytes, operation, keyConfig);
        result = { kind: 'text', data: outputText };
      }
      renderResult(result, operation);
    } catch (error) {
      showError(error instanceof Error ? error.message : 'Terjadi kesalahan saat memproses pesan.');
    }
  }

  /** Membuat nama file hasil berdasarkan nama file sumber dan operasi. */
  function buildDownloadName() {
    const baseName = selectedFile ? selectedFile.name : 'pesan';
    const suffix = currentOperation === 'encrypt' ? 'terenkripsi' : 'terdekripsi';
    return `${baseName}.${suffix}`;
  }

  /** Mengunduh hasil sebagai file teks atau byte sesuai algoritma. */
  function downloadResult() {
    if (!currentResult) return;
    const data = currentResult.kind === 'bytes'
      ? currentResult.data
      : new TextEncoder().encode(currentResult.data);
    const blob = new Blob([data], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = buildDownloadName();
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  /** Menyalin hasil teks ke clipboard. */
  async function copyResult() {
    if (!currentResult || currentResult.kind !== 'text') return;
    try {
      await navigator.clipboard.writeText(currentResult.data);
      $('#copyButton').textContent = '✓ Tersalin';
      window.setTimeout(() => { $('#copyButton').textContent = '▣ Salin hasil'; }, 1400);
    } catch (_) {
      showError('Clipboard tidak tersedia. Silakan pilih dan salin hasil secara manual.');
    }
  }

  /** Mengosongkan input, file, pesan kesalahan, dan hasil. */
  function resetWorkspace() {
    $('#messageInput').value = '';
    $('#fileInput').value = '';
    $('#textKey').value = 'KEY';
    selectedFile = null;
    $('#filePrompt').textContent = 'Klik untuk memilih file';
    $('#fileDetails').textContent = 'File teks maupun biner didukung';
    updateInputCounter();
    clearError();
    clearResult();
  }

  /** Memperbarui informasi file yang dipilih pengguna. */
  function handleFile(file) {
    if (!file) return;
    selectedFile = file;
    $('#filePrompt').textContent = file.name;
    $('#fileDetails').textContent = `${(file.size / 1024).toFixed(2)} KB · ${file.type || 'Tipe file tidak diketahui'}`;
    clearError();
    clearResult();
  }

  /** Mendaftarkan semua event listener antarmuka. */
  function bindEvents() {
    $$('.nav-item').forEach((button) => button.addEventListener('click', () => selectAlgorithm(button.dataset.algorithm)));
    $$('.segment').forEach((button) => button.addEventListener('click', () => setInputMode(button.dataset.inputMode)));
    $('#messageInput').addEventListener('input', updateInputCounter);
    $('#fileInput').addEventListener('change', (event) => handleFile(event.target.files[0]));
    $('#encryptButton').addEventListener('click', () => runCipher('encrypt'));
    $('#decryptButton').addEventListener('click', () => runCipher('decrypt'));
    $('#resetButton').addEventListener('click', resetWorkspace);
    $('#downloadButton').addEventListener('click', downloadResult);
    $('#copyButton').addEventListener('click', copyResult);

    const dropZone = $('#dropZone');
    ['dragenter', 'dragover'].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropZone.classList.add('drag-over');
    }));
    ['dragleave', 'drop'].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
      event.preventDefault();
      dropZone.classList.remove('drag-over');
    }));
    dropZone.addEventListener('drop', (event) => handleFile(event.dataTransfer.files[0]));
  }

  /** Memulai aplikasi setelah dokumen siap. */
  function initializeApp() {
    bindEvents();
    updateInputCounter();
    selectAlgorithm('vigenere');
  }

  initializeApp();
})();
