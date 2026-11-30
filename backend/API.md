# API backend M.B.A

Địa chỉ mặc định: `http://127.0.0.1:8080`.

Khởi động từ thư mục gốc của dự án:

```bash
./run-backend.sh
```

## Endpoint

| Phương thức | Đường dẫn | Chức năng |
|---|---|---|
| GET | `/api/health` | Kiểm tra backend hoạt động |
| POST | `/api/crypto/{algorithm}` | Thực hiện thuật toán |
| POST | `/api/keys/rsa` | Sinh khóa RSA 2048 bit, public X.509 / private PKCS#8 PEM |
| POST | `/api/keys/dh` | Sinh tham số DH 128 bit phục vụ học tập |

Import `M.B.A.postman_collection.json` trong thư mục backend vào Postman. Biến `baseUrl` mặc định trỏ đến cổng 8080.

Hai endpoint sinh khóa dùng chung giới hạn một yêu cầu đồng thời cho mỗi tiến trình. Yêu cầu đến khi đang bận nhận HTTP 429 và header `Retry-After: 5`; có thể thử lại sau. Triển khai công khai vẫn cần rate limiting tại reverse proxy.

## Cấu trúc yêu cầu

Content-Type: `application/json`.

```json
{
  "operation": "ENCRYPT",
  "input": "HELLO",
  "options": {"k": "3", "preserveCase": "true"}
}
```

`operation`: `ENCRYPT` hoặc `DECRYPT`; RSA văn bản thêm `SIGN`, `VERIFY`; DH chỉ dùng `EXCHANGE`. `options` phải là một object; giá trị tham số biểu diễn bằng chuỗi, kể cả số và boolean.

## Tham số của từng thuật toán

| algorithm | options chính | Ví dụ đầu vào → đầu ra |
|---|---|---|
| `caesar` | `k`: số nguyên, mặc định 3 | HELLO → KHOOR |
| `vigenere` | `key`: từ khóa A–Z, không rỗng | HELLO / KEY → RIJVS |
| `playfair` | `key`: từ khóa A–Z | INSTRUMENTS / MONARCHY → GATLMZCLRQXA |
| `affine` | `a`, `b`: mặc định 5,8; gcd(a,26)=1 | HELLO → RCLLA |
| `transposition` | `key`: hoán vị 1..n; `padding`: true/false | ATTACK / 3 1 2 → TKAATC |
| `hill` | `keyMode`: matrix/word; `matrix`: hàng cách nhau bằng dấu ; hoặc `key`: 4/9 chữ | HI / 3 3;2 5 → TC |
| `des` | `key`, `keyFormat`: HEX/TEXT, `format`: HEX/TEXT, `mode`: ECB/CBC, `padding`: NoPadding/PKCS5Padding; CBC thêm `iv` HEX | Xem mẫu Postman một khối ECB |
| `rsa` | `rsaMode`: number/text; số dùng `keySource`: primes/public; primes nhận `p,q,e`; public nhận `n,e` | 65 / p = 61, q = 53, e = 17 → 2790 |
| `dh` | `p,g,a,b`; tùy chọn `publicA,publicB` ghi đè giá trị công khai nhận được | p = 23, g = 5, a = 6, b = 15 → bí mật 2 |

Caesar/Vigenère/Affine nhận `preserveCase` (mặc định true). Các thuật toán cổ điển nhận `stripAccents` (mặc định false). Hệ mã hàng giữ Unicode theo code point, bao gồm emoji.

Playfair gộp I/J và loại ký tự ngoài A–Z. Hill dùng vector cột và thêm X khi bản rõ thiếu khối. Đệm không bị tự xóa sau giải mã.

### DES

Khóa đúng 8 byte. `keyFormat=HEX` cần 16 chữ HEX; `keyFormat=TEXT` tính theo byte UTF-8. `mode=CBC` cần `iv`16 chữ HEX. Định dạng dữ liệu `format=TEXT`: bản rõ UTF-8, bản mã Base64; `format=HEX`: đầu vào và đầu ra HEX. HEX không chứa khoảng trắng.

`NoPadding` cần dữ liệu chia hết 8 byte; chuỗi rỗng cho kết quả rỗng và không tạo bước tính giả. `PKCS5Padding` tự thêm/bỏ đệm và không nhận bản mã rỗng. `steps` thể hiện 16 vòng của khối đầu; các khối còn lại được xử lý đầy đủ bằng JCA.

### RSA văn bản và chữ ký

Đặt `rsaMode=text`:

- `ENCRYPT`: `publicKey` PEM; `input` là văn bản UTF-8. RSA-OAEP dùng SHA-256 và MGF1-SHA256; khóa 2048 bit giới hạn 190 byte.
- `DECRYPT`: `privateKey` PEM; `input` là bản mã Base64.
- `SIGN`: `privateKey` PEM; `input` là thông điệp. Kết quả là chữ ký Base64 theo RSA-PSS/SHA-256, salt 32 byte.
- `VERIFY`: `publicKey` PEM, `signature` Base64; `input` là thông điệp gốc. `details.valid` là true hoặc false.

Nhận khóa sinh bằng `POST /api/keys/rsa` với body `{}`. Nhập khóa văn bản từ 2048 đến 4096 bit. Không dùng chức năng sinh khóa của demo này làm dịch vụ quản lý khóa thực tế.

### Diffie–Hellman

`operation=EXCHANGE`; `input` có thể rỗng, hoặc là văn bản để minh họa Caesar bằng khóa `S mod 26`. Số được biểu diễn bằng chuỗi thập phân. `details` trả `publicA`, `publicB`, `secretA`, `secretB`, `match`; nếu hai bí mật khớp, có `caesarKey` và `caesarDemo` khi đã nhập văn bản.

Hỗ trợ nhóm nhỏ với g sinh toàn nhóm. Khi p lớn hơn 20 bit, yêu cầu safe prime p=2q+1. Giới hạn p 512 bit là giới hạn học tập, không phải cấu hình DH cho bảo mật thực tế. Từ chối các khóa công khai tầm thường; đây không phải giao thức DH có xác thực.

## Cấu trúc phản hồi

```json
{
  "algorithm": "caesar",
  "operation": "ENCRYPT",
  "result": "KHOOR",
  "normalizedInput": "HELLO",
  "steps": [
    {"label":"Ký tự 1","input":"H","output":"K","calculation":"7 + 3 mod 26 = 10"}
  ],
  "details": {"normalizedKey":3},
  "warnings": []
}
```

Mảng `steps` trong ví dụ được rút gọn. API giới hạn 100.000 ký tự đầu vào, 24 tham số và 20.000 ký tự mỗi giá trị tham số. Tối đa 80 bước hiển thị; kết quả vẫn được tính trên toàn bộ đầu vào.

Đầu vào sai trả HTTP 400:

```json
{"field":"a","message":"Khóa a không hợp lệ: gcd(a, 26) phải bằng 1."}
```

## Kiểm thử HTTP sau khi chạy backend

```bash
cd <thu-muc-du-an>
python3 scripts/smoke_api.py
```

Bộ kiểm tra gọi đủ 9 thuật toán, đối chiếu đáp án, giải mã ngược, thử RSA-OAEP/PSS và phản hồi lỗi 400. Các bài JUnit bổ sung ca Unicode, số lớn, khóa sai, hàng cuối thiếu, ma trận không khả nghịch và DES 100.000 ký tự HEX.
