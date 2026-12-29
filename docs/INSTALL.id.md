# Instalasi CIT RADAR

Kebutuhan server: Linux 64-bit, 2 CPU, RAM 4 GB, disk kosong 20 GB, Git, Python 3, dan akses internet keluar (HTTPS).

## 1. Pasang Docker

Lewati kalau `docker compose version` sudah menampilkan v2.24 ke atas.

```bash
curl -fsSL https://get.docker.com | sudo sh
```

## 2. Ambil kode

Lewati kalau foldernya sudah ada di server.

```bash
git clone https://github.com/Kuray12/cit-radar.git cit-radar
```

## 3. Jalankan installer

Ganti email dan alamatnya, lalu pilih salah satu:

```bash
cd cit-radar

# A: pakai IP, tanpa enkripsi (uji coba)
sudo bash scripts/install.sh email@anda.com http://IP-SERVER:8088

# B: pakai domain dan HTTPS (produksi)
sudo bash scripts/install.sh email@anda.com https://radar.domainanda.com
```

Installer membuat `.env` berisi kunci acak, membangun image, menjalankan semua layanan, lalu menampilkan **sandi sekali
pakai**. Catat, karena hanya tampil sekali.

## 4. Masuk

Buka alamat tadi, masuk sebagai `admin` dengan sandi sekali pakai, lalu buat sandi baru. Data terisi sendiri; CVE paling lama.

## Pilihan A: buka port

Buka port 8088 di firewall atau security group penyedia server, sebaiknya hanya untuk IP kantor Anda. Port yang dibuka
Docker tidak tertahan oleh `ufw`.

## Pilihan B: HTTPS dengan Caddy

Arahkan domain ke IP server, buka port 80 dan 443, pasang [Caddy](https://caddyserver.com/docs/install), isi
`/etc/caddy/Caddyfile` seperti ini, lalu jalankan `sudo systemctl reload caddy`:

```
radar.domainanda.com {
    reverse_proxy 127.0.0.1:8088
}
```

## Kalau ada masalah

| Masalah | Perintah |
|---|---|
| Cek status layanan | `sudo docker compose ps` |
| Lihat log | `sudo docker compose logs --tail 100 migrate api worker nginx` |
| Lupa sandi admin | `sudo docker compose exec api python -m app.cli reset-password admin` |
| Salah mengisi alamat | Ubah `CITRADAR_PUBLIC_URL`, `HTTP_BIND`, `HTTP_PORT` dan `CITRADAR_COOKIE_SECURE` di `.env`, lalu `sudo docker compose up -d --wait` |

Untuk alamat `http://IP`, isi `HTTP_BIND=0.0.0.0` dan `CITRADAR_COOKIE_SECURE=false`. Untuk domain HTTPS dengan Caddy, isi
`HTTP_BIND=127.0.0.1` dan `CITRADAR_COOKIE_SECURE=true`.

Simpan salinan `.env` di tempat aman dan jangan pernah meng-commit file itu.
