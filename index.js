const express = require('express');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs'); // untuk mengacak password
const jwt = require('jsonwebtoken'); // untuk membuat token

const app = express();
const prisma = new PrismaClient();
const PORT = 3000;
const JWT_SECRET = "api-juan"; // kunci untuk membuat token

app.use(express.json());

// Bagian Register
app.post('/register', async (req, res) => {
    try {
        const { name, email, password } = req.body;

        // untuk cek apakah email sudah dipakai
        const cekUser = await prisma.user.findUnique({ where: { email } });
        if (cekUser) {
            return res.status(400).json({ error: "Email sudah terdaftar!" });
        }

        // untuk mengacak password agar aman
        const hashedPassword = await bcrypt.hash(password, 10);

        // untuk menyimpan ke database
        const userBaru = await prisma.user.create({
            data: {
                name,
                email,
                password: hashedPassword // Simpan password yang sudah diacak
            }
        });

        res.json({ message: "Register berhasil!", data: { name: userBaru.name, email: userBaru.email } });
    } catch (error) {
        res.status(500).json({ error: "Gagal register" });
    }
});

// Bagian Login
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        // cari berdasarkan email
        const user = await prisma.user.findUnique({ where: { email } });
        if (!user) {
            return res.status(404).json({ error: "User tidak ditemukan" });
        }

        // cek apakah password benar
        const passwordCocok = await bcrypt.compare(password, user.password);
        if (!passwordCocok) {
            return res.status(401).json({ error: "Password salah!" });
        }

        // kalau cocok system akan membuat token agar user bisa login
        const token = jwt.sign(
            { id: user.id, email: user.email }, 
            JWT_SECRET,                         
            { expiresIn: '1h' }                 // Token akan basi dalam 1 jam
        );

        res.json({ message: "Login berhasil!", token: token });
    } catch (error) {
        res.status(500).json({ error: "Gagal login" });
    }
});


app.listen(PORT, () => {
    console.log(`Server berjalan di http://localhost:${PORT}`);
});