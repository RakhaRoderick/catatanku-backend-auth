require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(cors());
app.use(express.json());

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

// Middleware Authorization: cek token JWT dari header Authorization
const cekAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Akses ditolak, token tidak ditemukan' });
  }

  const token = authHeader.split(' ')[1];
  const { data: { user }, error } = await supabase.auth.getUser(token);

  if (error || !user) {
    return res.status(401).json({ error: 'Token tidak valid atau sesi sudah habis' });
  }

  req.user = user;
  next();
};

// Cek status server
app.get('/', (req, res) => {
  res.json({ message: 'Catatanku Auth API aktif!' });
});

// 1. AUTHENTICATION: Register akun baru
app.post('/register', async (req, res) => {
  const { nama, email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email dan password wajib diisi' });
  }

  const { data, error } = await supabase.auth.signUp({
    email,
    password,
    options: {
      data: { nama: nama || email.split('@')[0] }
    }
  });

  if (error) {
    return res.status(400).json({ error: error.message });
  }

  res.status(201).json({
    message: 'Registrasi berhasil',
    user: {
      id: data.user?.id,
      email: data.user?.email,
      nama: data.user?.user_metadata?.nama
    }
  });
});

// 2. AUTHENTICATION: Login & dapatkan JWT token
app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email dan password wajib diisi' });
  }

  const { data, error } = await supabase.auth.signInWithPassword({
    email,
    password
  });

  if (error || !data.session) {
    return res.status(401).json({ error: 'Email atau password salah' });
  }

  res.json({
    message: 'Login berhasil',
    token: data.session.access_token,
    user: {
      id: data.user.id,
      email: data.user.email,
      nama: data.user.user_metadata?.nama || email.split('@')[0]
    }
  });
});

// 3. AUTHORIZATION: Semua endpoint /catatan wajib bawa token & filter per user_id
app.get('/catatan', cekAuth, async (req, res) => {
  const { data, error } = await supabase
    .from('catatan')
    .select('*')
    .eq('user_id', req.user.id)
    .order('created_at', { ascending: false });

  if (error) return res.status(500).json({ error: error.message });
  res.json(data);
});

app.post('/catatan', cekAuth, async (req, res) => {
  const { judul, isi, kategori } = req.body;
  const { data, error } = await supabase
    .from('catatan')
    .insert([{
      judul,
      isi,
      kategori: kategori || 'Umum',
      user_id: req.user.id
    }])
    .select()
    .single();

  if (error) return res.status(500).json({ error: error.message });
  res.status(201).json(data);
});

app.put('/catatan/:id', cekAuth, async (req, res) => {
  const { id } = req.params;
  const { judul, isi, kategori } = req.body;
  const { data, error } = await supabase
    .from('catatan')
    .update({ judul, isi, kategori: kategori || 'Umum' })
    .eq('id', id)
    .eq('user_id', req.user.id)
    .select()
    .maybeSingle();

  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: 'Catatan tidak ditemukan' });
  res.json(data);
});

app.delete('/catatan/:id', cekAuth, async (req, res) => {
  const { id } = req.params;
  const { error } = await supabase
    .from('catatan')
    .delete()
    .eq('id', id)
    .eq('user_id', req.user.id);

  if (error) return res.status(500).json({ error: error.message });
  res.json({ message: 'Catatan berhasil dihapus' });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server berjalan di port ${PORT}`));

module.exports = app;