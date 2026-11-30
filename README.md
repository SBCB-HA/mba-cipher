# M.B.A — Phòng thực hành chín hệ mật mã

Ứng dụng học tập với giao diện **ReactJS** và API **Java Spring Boot**. Giao diện nền sáng theo bản duyệt M.B.A; mọi kết quả thực hành được tính ở backend.

## Chạy trên máy hiện tại

Clone repository và mở terminal tại thư mục dự án.

Mở hai terminal trong thư mục này:

```bash
# Terminal 1: biên dịch, kiểm thử và chạy Spring Boot tại cổng 8080
./run-backend.sh
```

```bash
# Terminal 2: chạy React/Vite tại cổng 5173
./run-frontend.sh
```

Mở **http://127.0.0.1:5173**. Dừng từng terminal bằng `Ctrl+C`.

Yêu cầu: Java 21+, Node.js 22.12+ và Maven 3.9+. Cài Maven và bảo đảm lệnh `mvn` có trong PATH; script cũng hỗ trợ bản Maven tùy chọn tại `.tools/apache-maven-3.9.9`. Lần chạy đầu cần Internet để tải dependency. Không cần cơ sở dữ liệu.

Trong IntelliJ: mở `backend/pom.xml`, chọn JDK 21, chờ Maven tải dependency, rồi chạy `vn.mba.cipher.CipherApplication`. Frontend chạy `npm ci` và `npm run dev` từ thư mục `frontend`.

## Cấu trúc

```text
mba-cipher/
├── backend/                 # Spring Boot, các service mật mã, kiểm thử JUnit
│   ├── pom.xml
│   └── src/
├── frontend/                # React, Vite, giao diện responsive
│   ├── src/
│   ├── package.json
│   └── vite.config.js
├── run-backend.sh
├── run-frontend.sh
└── README.md
```

Trong chế độ phát triển, Vite chuyển `/api` đến `127.0.0.1:8080`. Backend mặc định chỉ lắng nghe loopback để thực hành cục bộ.

## Chín thuật toán và quy ước

| Thuật toán | Chức năng và trường hợp đặc biệt |
|---|---|
| Caesar | Khóa nguyên âm/lớn chuẩn hóa modulo 26; giữ ký tự ngoài A–Z. |
| Vigenère | Khóa A–Z, không rỗng; dấu câu không tăng chỉ số khóa. |
| Playfair | Bảng 5×5, gộp I/J; chèn X hoặc Q cho cặp trùng và khối lẻ; giữ đệm khi giải mã. |
| Affine | Kiểm tra gcd(a,26)=1; nghịch đảo modulo; khóa âm. |
| Hệ mã hàng | Chuyển vị cột bằng hoán vị đánh số từ 1; hàng cuối có hoặc không đệm. |
| Hill | Ma trận 2×2/3×3 hoặc từ khóa 4/9 chữ; vector cột; kiểm tra gcd(det(K),26)=1. |
| DES | TEXT UTF-8 ↔ Base64 hoặc HEX ↔ HEX; khóa HEX/TEXT 8 byte; ECB/CBC; IV; PKCS#5/NoPadding; phân tích 16 vòng của khối đầu. |
| RSA | Số nguyên từ p,q,e hoặc khóa công khai n,e; văn bản RSA-OAEP SHA-256; ký/xác minh RSA-PSS SHA-256; sinh khóa PEM 2048 bit. |
| Diffie–Hellman | Nhập/sinh tham số; kiểm tra nhóm; tính A,B và hai bí mật; thử nhập khóa công khai nhận được; demo Caesar với k=S mod 26. |

Đối với mật mã cổ điển, mặc định dùng A=0,…,Z=25. Tùy chọn bỏ dấu tiếng Việt làm mất dấu gốc. Playfair/Hill chuẩn hóa về A–Z. Ký tự đệm X không bị tự xóa vì có thể thuộc dữ liệu gốc.

DES và các mật mã cổ điển dành cho học tập. RSA số nguyên không có padding là ví dụ công thức. Văn bản RSA sử dụng OAEP/PSS thông qua JCA; OAEP 2048 bit/SHA-256 giới hạn 190 byte mỗi thông điệp. DH sinh tham số nhỏ 128 bit để quan sát và giới hạn 512 bit cho dữ liệu nhập; **không dùng thay một giao thức trao đổi khóa đã xác thực trong sản phẩm thực tế**. Khóa, bản rõ và bước tính đi đến backend cục bộ trong phiên; không đưa máy chủ này lên Internet để xử lý bí mật thực.

Lịch sử thực hành chỉ phục vụ phiên làm việc, không phải kho lưu trữ khóa bí mật. Không có đăng nhập, cơ sở dữ liệu hoặc lịch sử server lâu dài trong phiên bản này.

## API

`GET /api/health` kiểm tra backend.

`POST /api/crypto/{algorithm}` hỗ trợ tên:
`caesar`, `vigenere`, `playfair`, `affine`, `transposition`, `hill`, `des`, `rsa`, `dh`.

Ví dụ body Caesar:

```json
{
  "operation": "ENCRYPT",
  "input": "HELLO",
  "options": { "k": "3", "preserveCase": "true" }
}
```

Thao tác: `ENCRYPT`, `DECRYPT`; RSA văn bản bổ sung `SIGN`, `VERIFY`; DH dùng `EXCHANGE`. Các giá trị `options` đều là chuỗi. Số lớn RSA/DH truyền ở dạng chuỗi thập phân, không chuyển thành số thực JavaScript.

Phản hồi chứa `algorithm`, `operation`, `result`, `normalizedInput`, `steps`, `details`, `warnings`. Lỗi đầu vào trả HTTP 400 và `{ "field": "...", "message": "..." }`. Tối đa 100.000 ký tự đầu vào; hiển thị tối đa 80 bước tính.

`POST /api/keys/rsa`: sinh khóa, trả `publicKey` và `privateKey` dạng PEM.

`POST /api/keys/dh`: sinh safe prime, phần tử sinh và hai số mũ bí mật minh họa.

## Build và kiểm thử

```bash
cd backend
mvn test
mvn package
```

```bash
cd frontend
npm ci
npm run build
```

Vite `dist` là bản build giao diện. Khi triển khai, cấu hình reverse proxy cùng origin cho `/api` đến Spring Boot; Vite dev proxy chỉ hoạt động khi chạy dev server. Chưa cấu hình triển khai cloud trong dự án này.

## Nguồn đối chiếu

- [Handbook of Applied Cryptography, Chương 7](https://cacr.uwaterloo.ca/hac/about/chap7.pdf).
- [NIST FIPS 46-3 — DES](https://csrc.nist.gov/pubs/fips/46-3/final).
- [NIST SP 800-38A — các chế độ mã khối](https://csrc.nist.gov/pubs/sp/800/38/a/final).
- [RFC 8017 — RSA-OAEP và RSA-PSS](https://www.rfc-editor.org/rfc/rfc8017.html).
- [NIST SP 800-56A Rev. 3 — thỏa thuận khóa](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final).
- [Oracle Java 21 JCA](https://docs.oracle.com/en/java/javase/21/security/java-cryptography-architecture-jca-reference-guide.html).

## Kết quả xác minh backend

Backend đã qua 23 bài JUnit (không lỗi) và bộ kiểm tra HTTP `scripts/smoke_api.py` cho đủ chín thuật toán, RSA-OAEP/PSS và HTTP 400. Tham khảo [API.md](backend/API.md) và import [Postman collection](backend/M.B.A.postman_collection.json) để thử các request.


## Đưa giao diện lên Vercel

Trong Vercel, import repository GitHub và đặt **Root Directory** là `frontend`. Framework Vite, lệnh build `npm run build`, và thư mục output `dist`.

Backend có Dockerfile tại `backend/Dockerfile`; build từ thư mục `backend` bằng `docker build -t mba-cipher-backend .`.

FE gọi API qua `VITE_API_BASE_URL`. Khi chạy local, để trống biến này để Vite proxy `/api` đến backend tại `127.0.0.1:8080`. Khi deploy, đặt biến này thành URL HTTPS của backend đã host riêng. Backend Spring Boot cần chạy ở host có hỗ trợ Java; cấu hình `SERVER_ADDRESS=0.0.0.0` và `CORS_ALLOWED_ORIGINS=https://<domain-vercel-cua-ban>`. Nếu dùng domain preview, thêm domain preview vào danh sách origin.

Backend chỉ cho phép một lần sinh khóa RSA hoặc tham số DH đồng thời trên mỗi tiến trình; yêu cầu dư nhận HTTP 429. Đây là giới hạn đồng thời, không phải giới hạn tần suất hoặc bảo vệ toàn diện: khi đưa lên Internet cần thêm rate limiting tại reverse proxy và giới hạn tài nguyên trên host.
