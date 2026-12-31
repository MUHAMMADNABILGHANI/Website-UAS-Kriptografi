# CipherLab — Project Akhir Kriptografi

Aplikasi web sederhana untuk mengimplementasikan enam algoritma kriptografi klasik:

1. Vigenere Cipher
2. Auto-Key Vigenere Cipher
3. Extended Vigenere Cipher (byte 0–255)
4. Playfair Cipher
5. Affine Cipher
6. Hill Cipher

## Cara menjalankan

1. Ekstrak folder project.
2. Buka `index.html` menggunakan browser modern (Chrome, Edge, atau Firefox).
3. Pilih algoritma pada menu sebelah kiri.
4. Pilih sumber pesan: teks langsung atau upload file.
5. Masukkan kunci sesuai algoritma.
6. Tekan **Enkripsi** atau **Dekripsi**.
7. Salin atau unduh hasil dari panel output.

Aplikasi berjalan di browser dan tidak membutuhkan server, database, framework, maupun koneksi internet untuk pemrosesan cipher. Font dari Google Fonts hanya menjadi tambahan tampilan; jika tidak tersedia, aplikasi memakai font cadangan.

## Format kunci

- **Vigenere / Auto-Key / Playfair:** kata kunci teks, karakter selain A–Z diabaikan.
- **Extended Vigenere:** kunci teks UTF-8, diproses sebagai deretan byte.
- **Affine:** dua bilangan bulat `a` dan `b`. Nilai `a` wajib relatif prima terhadap 26.
- **Hill:** elemen matriks dipisahkan koma atau spasi, ditulis berurutan per baris. Contoh `3, 3, 2, 5` untuk matriks 2×2. Ukuran 2×2 sampai 4×4 diterima jika matriks memiliki invers modulo 26.

## Catatan algoritma

- Cipher alfabet 26 huruf hanya mengambil karakter ASCII A–Z/a–z. Angka, spasi, tanda baca, dan byte selain huruf dibuang. Output dinormalisasi menjadi huruf kapital.
- Playfair memakai matriks 5×5 sehingga I dan J digabung menjadi I. Proses enkripsi dapat menambah X atau Q sebagai filler. Penghapusan filler pada dekripsi bersifat heuristik karena tidak selalu dapat dibedakan dari huruf asli.
- Hill menambahkan X jika panjang plaintext tidak habis dibagi ukuran matriks. Opsi penghapusan padding tersedia ketika dekripsi; periksa plaintext yang memang berakhir dengan X.
- Extended Vigenere memproses byte secara langsung sehingga mendukung file biner dan menjaga byte asli ketika dilakukan dekripsi dengan kunci yang sama.

## Pengujian otomatis

Dengan Node.js terpasang, jalankan dari folder project:

```bash
node tests.cjs
```

Pengujian mencakup contoh Vigenere, round-trip Auto-Key, round-trip byte Extended Vigenere, Playfair, Affine, Hill, dan validasi kunci.

## Struktur folder

```text
project_akhir_kriptografi/
├── index.html
├── style.css
├── cipher.js
├── app.js
├── tests.cjs
└── README.md
```
