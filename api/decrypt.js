// Menggunakan 'crypto' library bawaan Node.js
const crypto = require('crypto');

// Algoritma yang digunakan (harus sama persis dengan encrypt.js)
const ALGORITHM = 'aes-256-gcm';

// Ambil Kunci Rahasia dari Vercel Environment Variable
const SECRET_KEY_HEX = process.env.DECRYPTION_KEY;

module.exports = async (request, response) => {
  // 1. Periksa Kunci Rahasia
  if (!SECRET_KEY_HEX) {
    return response.status(500).json({ error: 'Kunci rahasia server tidak diatur.' });
  }
  
  const key = Buffer.from(SECRET_KEY_HEX, 'hex');
  
  if (key.length !== 32) {
     return response.status(500).json({ error: 'Konfigurasi kunci server tidak valid.' });
  }

  // 2. Ambil data yang ingin didekripsi dari body POST
  const { data } = request.body;
  if (!data) {
    return response.status(400).json({ error: 'Membutuhkan "data" terenkripsi di dalam body.' });
  }

  try {
    // 3. Pisahkan kembali data (IV:AuthTag:Ciphertext)
    const parts = data.split(':');
    if (parts.length !== 3) {
      return response.status(400).json({ error: 'Format data tidak valid.' });
    }

    // Ubah kembali dari Hex ke Buffer
    const iv = Buffer.from(parts[0], 'hex');
    const authTag = Buffer.from(parts[1], 'hex');
    const encryptedText = parts[2];

    // 4. Proses Dekripsi
    // Buat decipher
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    
    // Set "auth tag" (ini akan memverifikasi data tidak dirusak)
    decipher.setAuthTag(authTag);
    
    // Dekripsi data
    let decrypted = decipher.update(encryptedText, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    // 5. Kirim kembali teks aslinya
    response.status(200).json({
      decryptedText: decrypted
    });

  } catch (error) {
    // Ini PENTING: Error akan terjadi jika kunci salah atau data dirusak
    console.error(error);
    response.status(500).json({ error: 'Dekripsi gagal. Kunci salah atau data korup.' });
  }
};
