# OWASP-Juice-Shop-SQL-Injection-SQLmap

Dokumentasi pengujian kerentanan **SQL Injection (*Boolean-based blind*)** menggunakan `sqlmap` pada target **OWASP Juice Shop** (`http://192.168.1.21:3000`) di lingkungan Kali Linux dengan dukungan analisis lalu lintas HTTP menggunakan peramban **Firefox** dan **Burp Suite Professional**.

Kerentanan SQL Injection terjadi ketika masukan yang dikendalikan pengguna (termasuk *HTTP header* seperti `Referer`) diproses ke dalam kueri basis data tanpa validasi maupun parameterisasi yang memadai. Kondisi ini memungkinkan penyerang memanipulasi logika evaluasi kueri SQL untuk mengidentifikasi struktur serta melakukan enumerasi tabel pada basis data *back-end*.

---

## Ringkasan Temuan

| Parameter | Detail Temuan |
| :--- | :--- |
| **Jenis Kerentanan** | *SQL Injection* — *Boolean-based blind* (`AND boolean-based blind - WHERE or HAVING clause`) |
| **Klasifikasi Standar** | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) (*Improper Neutralization of Special Elements used in an SQL Command*) / [OWASP Top 10 A03:2021](https://owasp.org/Top10/A03_2021-Injection/) |
| **Tingkat Keparahan** | **High** |
| **Aplikasi Target** | OWASP Juice Shop (`http://192.168.1.21:3000` / *internal host* `172.17.0.1:3000`) |
| **Rute & Titik Injeksi** | Rute `/#/est/user/whoami?fields=email` dengan titik injeksi pada header HTTP **`Referer`** |
| **Back-end DBMS** | MySQL (`MySQL 8 — Drizzle fork`) |
| **Perilaku yang Diamati** | `sqlmap` mengonfirmasi injeksi *boolean-based blind* pada header `Referer` dan berhasil melakukan enumerasi daftar tabel pada basis data `mastar` (output tersimpan di `/home/kali/.local/share/sqlmap/output/192.168.1.21`). |

---

## Penilaian Tingkat Keparahan (*Severity Rating*)

| Tingkat | Definisi Kriteria |
| :--- | :--- |
| **Critical** | Kerentanan yang memungkinkan pengambilalihan sistem secara penuh atau dampak luas tanpa interaksi kompleks, seperti *Remote Code Execution* (RCE) langsung pada server atau akses data sensitif skala besar secara langsung. |
| **High** *(Temuan Ini)* | Kerentanan yang memberikan dampak besar terhadap kerahasiaan, integritas, atau ketersediaan data dan akun pengguna, seperti eksfiltrasi struktur/isi basis data, *authentication bypass* kritis, atau akses tidak sah berskala luas. |
| **Medium** | Kerentanan dengan dampak moderat atau memerlukan prasyarat/interaksi tertentu (seperti mengarahkan korban membuka tautan berbahaya) dengan paparan informasi yang terbatas. |
| **Low** | Kerentanan dengan dampak minimal, bersifat informasional, atau kelemahan minor yang sulit dimanfaatkan secara mandiri tanpa kerentanan pendukung lain. |

> **Kesimpulan Tingkat Keparahan:** Bug SQL Injection pada temuan ini diklasifikasikan sebagai **High** karena injeksi SQL pada parameter permintaan HTTP (*header* `Referer`) berpotensi mengekspos arsitektur tabel maupun isi basis data secara sistematis apabila kueri tidak diparameterisasi dengan aman.

---

## Catatan Teknis & Metodologi Pengujian

### 1. Eksekusi Pemindaian Otomatis (`sqlmap`)
Pengujian dilakukan dengan menargetkan rute terkait menggunakan opsi `--level=3`, `--risk=3`, teknik `--technique=B` (*boolean-based blind*), 10 *threads*, serta kombinasi skrip *tamper* untuk menguji ketahanan filter input:

```bash
sqlmap --url "http://192.168.1.21:3000/#/est/user/whoami?fields=email" \
  --random-agent \
  --threads="10" \
  --level=3 \
  --risk=3 \
  --no-cast \
  --tamper=apostrophemask,apostrophenullencode,base64encode,between,percentage \
  --technique=B \
  --batch \
  -D mastar \
  --common-tables
```

* **Identifikasi Titik Injeksi:** `sqlmap` mendeteksi header `Referer` rentan terhadap vektor `AND boolean-based blind - WHERE or HAVING clause` dengan identifikasi *back-end* DBMS `MySQL 8 (Drizzle fork)`.
* **Enumerasi Basis Data:** Selama enumerasi tabel pada basis data `mastar` (tercatat `2939 tables` diperiksa), muncul 1 kali peringatan `HTTP 408 (Request Timeout)` akibat beban *threading*, dan seluruh log hasil pemindaian tercatat di `/home/kali/.local/share/sqlmap/output/192.168.1.21`.

### 2. Pengamatan Lalu Lintas HTTP (Burp Suite Professional)
* Modul **Logger** dan **Repeater** merekam permintaan `GET /rest/user/whoami?fields=email` menuju *host* `172.17.0.1:3000` dengan respons `200 OK` (`{"user":{}}`).
* Teridentifikasi pula *header* respons tambahan seperti `Access-Control-Allow-Origin: *` dan `X-Recruiting: /#/jobs`.

---

## Dampak (*Impact*)

* **Enumerasi Struktur & Eksfiltrasi Data:** Penyerang dapat memanfaatkan teknik *boolean-based blind* untuk mengekstrak nama basis data, tabel, kolom, hingga isi catatan sensitif (seperti kredensial pengguna atau data transaksi) secara bertahap.
* **Penurunan Integritas & Kerahasiaan Basis Data:** Apabila hak akses akun basis data yang digunakan aplikasi terlalu longgar, manipulasi kueri berpotensi berkembang ke arah modifikasi atau penghapusan data aplikasi.


## Log Bukti Visual

*(Sesuaikan path folder jika tangkapan layar disimpan di dalam subdirektori seperti `screenshots/`)*

* [`Screenshot_2026-11-30_12_20_59.png`](Screenshot_2026-11-30_12_20_59.png) — Tampilan antarmuka OWASP Juice Shop di peramban Firefox pada URL `http://192.168.1.21:3000/#/est/user/whoami?fields=email`.
* [`Screenshot_2026-11-30_12_23_35.png`](Screenshot_2026-11-30_12_23_35.png) — Tab *Logger* pada Burp Suite Professional yang mencatat permintaan HTTP terhadap `172.17.0.1:3000` termasuk `GET /rest/user/whoami?fields=email` dengan respons `HTTP 200`.
* [`Screenshot_2026-11-30_12_23_47.png`](Screenshot_2026-11-30_12_23_47.png) — Tab *Repeater* pada Burp Suite Professional untuk `GET /rest/user/whoami?fields=email` yang mengembalikan respons `200 OK` (`{"user":{}}`).
* [`Screenshot_2026-11-30_12_33_47.png`](Screenshot_2026-11-30_12_33_47.png) — Terminal Kali Linux saat menjalankan perintah `sqlmap` terhadap `http://192.168.1.21:3000/#/est/user/whoami?fields=email` dan memuat skrip *tamper*.
* [`Screenshot_2026-11-30_12_33_57.png`](Screenshot_2026-11-30_12_33_57.png) — Output `sqlmap` yang menampilkan parameter rentan `Referer` (*boolean-based blind*), *back-end* DBMS MySQL, serta awal proses pengecekan tabel pada basis data `mastar`.
* [`Screenshot_2026-11-30_12_34_07.png`](Screenshot_2026-11-30_12_34_07.png) — Proses enumerasi nama tabel yang ditemukan oleh `sqlmap` pada basis data `mastar`.
* [`Screenshot_2026-11-30_12_36_50.png`](Screenshot_2026-11-30_12_36_50.png) — Tampilan tabel hasil enumerasi pada basis data `mastar` (`2939 tables`) di terminal `sqlmap`.
* [`Screenshot_2026-11-30_12_37_00.png`](Screenshot_2026-11-30_12_37_00.png) — Kelanjutan daftar tabel hasil enumerasi `sqlmap` pada basis data `mastar`.
* [`Screenshot_2026-11-30_12_37_04.png`](Screenshot_2026-11-30_12_37_04.png) — Bagian akhir daftar tabel hasil enumerasi `sqlmap`, catatan `408 (Request Timeout) - 1 times`, serta lokasi penyimpanan hasil di `/home/kali/.local/share/sqlmap/output/192.168.1.21`.

---

## Referensi

* **Status CVE:** Tidak Berlaku (*Pengujian dilakukan pada lingkungan laboratorium pelatihan OWASP Juice Shop, sehingga temuan dipetakan ke klasifikasi kelemahan perangkat lunak standar CWE/OWASP*).
* [CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')](https://cwe.mitre.org/data/definitions/89.html)
* [OWASP Top 10:2021 — A03:2021 Injection](https://owasp.org/Top10/A03_2021-Injection/)
* [OWASP Web Security Testing Guide — Testing for SQL Injection](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection)
* [Dokumentasi Resmi OWASP Juice Shop](https://pwning.owasp-juice.shop/)
