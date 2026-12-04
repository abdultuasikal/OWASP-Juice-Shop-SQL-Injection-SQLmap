# OWASP-Juice-Shop-SQL-Injection-SQLmap

Deskripsi: SQL Injection adalah kerentanan keamanan web yang terjadi ketika masukan yang dikendalikan pengguna disertakan ke dalam kueri basis data tanpa validasi atau parameterisasi yang memadai, sehingga memungkinkan manipulasi logika kueri atau pembacaan data basis data. Pada pengujian ini, pemindaian menggunakan sqlmap terhadap target pada rute `http://192.168.1.21:3000/#/est/user/whoami?fields=email` mengidentifikasi titik injeksi boolean-based blind pada parameter header `Referer` dan melakukan enumerasi tabel pada basis data yang terdeteksi.

OWASP-Juice-Shop-SQLi-SQLmap
Dokumentasi pengujian kerentanan SQL Injection menggunakan sqlmap pada target `http://192.168.1.21:3000` (`/#/est/user/whoami?fields=email`) di Kali Linux menggunakan peramban Firefox dan Burp Suite Professional.

Ringkasan Temuan

- Jenis Kerentanan: SQL Injection — Boolean-based blind (CWE-89)
- Tingkat Keparahan Bug Ini: High
- Aplikasi Target: `http://192.168.1.21:3000` (tampilan antarmuka OWASP Juice Shop)
- Rute dan Parameter Terdampak: Rute `/#/est/user/whoami?fields=email` dengan titik injeksi teridentifikasi pada header `Referer`
- Perintah dan Payload Pengujian: `sqlmap --url "http://192.168.1.21:3000/#/est/user/whoami?fields=email" --random-agent --threads="10" --level=3 --risk=3 --no-cast --tamper=apostrophemask,apostrophenullencode,base64encode,between,percentage --technique=B --batch -D mastar --common-tables` (payload boolean-based blind pada `Referer`)
- Perilaku yang Diamati: sqlmap mendeteksi kerentanan boolean-based blind pada parameter `Referer`, mengidentifikasi back-end DBMS sebagai MySQL, dan melakukan enumerasi daftar tabel pada basis data `mastar` (dengan hasil output tersimpan di `/home/kali/.local/share/sqlmap/output/192.168.1.21`).

## Tingkat Keparahan (Critical, High, Medium, Low)

- Critical: Kerentanan yang memungkinkan kompromi sistem secara penuh atau dampak luas tanpa interaksi pengguna yang kompleks, seperti Remote Code Execution (RCE) langsung pada server atau akses data sensitif skala besar secara luas.
- High: Kerentanan yang memberikan dampak besar terhadap kerahasiaan, integritas, atau ketersediaan data dan akun pengguna, seperti eksfiltrasi data sensitif, bypass autentikasi kritis, atau akses tidak sah berskala luas. Bug SQL Injection pada temuan ini berada pada tingkat High.
- Medium: Kerentanan yang memberikan dampak moderat atau memerlukan interaksi maupun kondisi tertentu seperti mengarahkan korban membuka tautan berisi payload XSS, paparan informasi terbatas, atau kelemahan yang dampaknya bergantung pada kontrol keamanan lain.
- Low: Kerentanan dengan dampak kecil atau bersifat informasional maupun kelemahan minor yang sulit dimanfaatkan secara mandiri tanpa kerentanan pendukung lain.

Kesimpulan Tingkat Keparahan Temuan: Bug SQL Injection pada temuan ini diklasifikasikan sebagai High karena injeksi SQL yang terkonfirmasi pada parameter permintaan berpotensi mengekspos struktur maupun isi basis data serta memengaruhi integritas atau kerahasiaan data aplikasi apabila masukan tidak diparameterisasi dengan aman.

## Catatan Teknis dan Rekognisi

- Titik Injeksi dan Teknik: sqlmap mengidentifikasi `Referer` sebagai parameter rentan dengan tipe `boolean-based blind` (`AND boolean-based blind - WHERE or HAVING clause`) dan mendeteksi back-end DBMS MySQL (`MySQL 8 (Drizzle fork)`).
- Pengamatan Burp Suite Pro: Logger dan Repeater mencatat permintaan HTTP seperti `GET /rest/user/whoami?fields=email` terhadap host `172.17.0.1:3000` dengan respons `200 OK` (`{"user":{}}`) serta header respons seperti `Access-Control-Allow-Origin: *` dan `X-Recruiting: /#/jobs`.
- Eksekusi SQLmap dan Penyimpanan Output: Pengujian dijalankan dengan `--level=3`, `--risk=3`, `--technique=B`, 10 threads, serta beberapa skrip tamper; selama enumerasi tabel pada basis data `mastar` tercatat 1 kali peringatan HTTP `408 (Request Timeout)` dan hasil output dicatat di `/home/kali/.local/share/sqlmap/output/192.168.1.21`.

## Dampak

- Pembacaan Struktur dan Data Basis Data: Penyerang dapat memanfaatkan titik injeksi SQL untuk melakukan enumerasi tabel, kolom, maupun catatan data di dalam basis data yang dapat dijangkau.
- Risiko Kompromi Data dan Manipulasi Kueri: Apabila kontrol akses dan sanitasi masukan lemah, manipulasi kueri SQL dapat berdampak pada kerahasiaan serta integritas data aplikasi.

## Log Bukti

- Screenshot_2026-11-30_12_20_59.png: Tampilan antarmuka OWASP Juice Shop di peramban Firefox pada URL `http://192.168.1.21:3000/#/est/user/whoami?fields=email`.
- Screenshot_2026-11-30_12_23_35.png: Tab Logger pada Burp Suite Professional yang mencatat permintaan HTTP terhadap `172.17.0.1:3000` termasuk `GET /rest/user/whoami?fields=email` dengan respons HTTP 200.
- Screenshot_2026-11-30_12_23_47.png: Tab Repeater pada Burp Suite Professional untuk `GET /rest/user/whoami?fields=email` yang mengembalikan respons `200 OK` (`{"user":{}}`).
- Screenshot_2026-11-30_12_33_47.png: Terminal Kali Linux saat menjalankan perintah `sqlmap` terhadap `http://192.168.1.21:3000/#/est/user/whoami?fields=email` dan memuat skrip tamper.
- Screenshot_2026-11-30_12_33_57.png: Output sqlmap yang menampilkan parameter rentan `Referer` (`boolean-based blind`), back-end DBMS MySQL, serta awal proses pengecekan tabel pada basis data `mastar`.
- Screenshot_2026-11-30_12_34_07.png: Proses enumerasi nama tabel yang ditemukan oleh sqlmap pada basis data `mastar`.
- Screenshot_2026-11-30_12_36_50.png: Tampilan tabel hasil enumerasi pada basis data `mastar` (`2939 tables`) di terminal sqlmap.
- Screenshot_2026-11-30_12_37_00.png: Kelanjutan daftar tabel hasil enumerasi sqlmap pada basis data `mastar`.
- Screenshot_2026-11-30_12_37_04.png: Bagian akhir daftar tabel hasil enumerasi sqlmap, catatan `408 (Request Timeout) - 1 times`, serta lokasi penyimpanan hasil di `/home/kali/.local/share/sqlmap/output/192.168.1.21`.

## Referensi

- Status CVE: Tidak Berlaku (Tidak ada ID CVE yang ditetapkan karena pengujian dilakukan pada lingkungan laboratorium/pelatihan, sehingga temuan dipetakan ke klasifikasi kerentanan standar dibandingkan CVE perangkat lunak tertentu)
- CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') (https://cwe.mitre.org/data/definitions/89.html)
- OWASP Top 10:2021 - A03:2021 Injection (https://owasp.org/Top10/A03_2021-Injection/)
- OWASP Testing Guide: Testing for SQL Injection (https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/05-Testing_for_SQL_Injection)
- Dokumentasi OWASP Juice Shop (https://pwning.owasp-juice.shop/)
```[cite: 22, 23, 24, 25, 26, 27, 28, 29, 30]
