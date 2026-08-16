"""
| Vấn đề                                            | Nguy cơ                                                                                                                                    | Cách khắc phục                                                                                      |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- |
| **1. Mật khẩu được so sánh trực tiếp**            | Có thể đang lưu mật khẩu dạng plaintext. Nếu database bị lộ, toàn bộ mật khẩu người dùng bị lộ.                                            | Sử dụng **Bcrypt** để băm và kiểm tra mật khẩu bằng `bcrypt.checkpw()`.                             |
| **2. Mật khẩu được đưa vào JWT Payload**          | JWT chứa `"password": user.password`. Payload của JWT có thể được giải mã và đọc, dù không thể sửa nếu không có secret key.                | **Tuyệt đối không đưa mật khẩu vào JWT**. Chỉ lưu các thông tin cần thiết như `sub`, `role`, `exp`. |
| **3. Secret key `"123456"` được hard-code**       | Secret quá yếu và nằm trực tiếp trong source code. Nếu bị lộ, kẻ tấn công có thể tự tạo JWT hợp lệ.                                        | Dùng secret key đủ mạnh và lưu trong **biến môi trường `.env`**.                                    |
| **4. JWT không có thời gian hết hạn (`exp`)**     | Token có thể tồn tại vô thời hạn. Nếu token bị đánh cắp, kẻ tấn công có thể sử dụng lâu dài.                                               | Thêm trường `exp` để giới hạn thời gian sống của token, ví dụ **30 phút**.                          |
| **5. JWT chứa quá nhiều thông tin**               | Email, password và role đều nằm trong payload. Payload không được mã hóa bí mật, chỉ được encode. Điều này làm lộ dữ liệu không cần thiết. | Chỉ đưa thông tin cần thiết vào token, ví dụ `sub` và `role`.                                       |
| **6. Thông báo lỗi phân biệt email và mật khẩu**  | `"Email không tồn tại"` và `"Mật khẩu không chính xác"` giúp attacker biết email nào đã đăng ký, hỗ trợ việc dò tài khoản.                 | Dùng thông báo chung như **"Email hoặc mật khẩu không chính xác"**.                                 |
| **7. Không kiểm tra dữ liệu đầu vào đầy đủ**      | Email hoặc password không hợp lệ có thể gây lỗi hoặc tạo dữ liệu không đúng quy tắc.                                                       | Dùng **Pydantic** để validate `email`, `password` trước khi xử lý.                                  |
| **8. Không có cơ chế kiểm soát số lần đăng nhập** | Attacker có thể gửi rất nhiều request để brute-force mật khẩu.                                                                             | Áp dụng **rate limiting**, giới hạn số lần đăng nhập thất bại hoặc khóa tạm thời tài khoản.         |


"""


"""
LUỒNG XỬ LÝ ĐĂNG NHẬP

1. Người dùng gửi email và mật khẩu đến API /login.

2. Hệ thống tìm user trong database dựa trên email.

3. Nếu không tìm thấy user, trả về thông báo chung:
   "Email hoặc mật khẩu không chính xác".
   Không nói rõ email có tồn tại hay không.

4. Nếu tìm thấy user, hệ thống lấy mật khẩu đã được băm bằng Bcrypt
   trong database và dùng bcrypt.checkpw() để kiểm tra mật khẩu người dùng nhập.

5. Nếu mật khẩu không đúng, trả về thông báo lỗi.

6. Nếu mật khẩu đúng, hệ thống tạo JWT.

7. JWT chỉ chứa những thông tin cần thiết:
   - sub: email hoặc user_id
   - role: quyền của người dùng
   - exp: thời gian hết hạn của token

8. Mật khẩu tuyệt đối không được đưa vào JWT.

9. Secret key dùng để ký JWT được lấy từ biến môi trường,
   không viết trực tiếp trong source code.

10. API trả access_token cho người dùng.
"""

import os
import bcrypt
import jwt

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr

from database import get_db
from models import User


router = APIRouter()


SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise ValueError("SECRET_KEY chưa được cấu hình")


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


@router.post("/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):

    user = db.query(User).filter(User.email == data.email).first()

    if user is None:
        return {
            "success": False,
            "message": "Email hoặc mật khẩu không chính xác"
        }

    password_correct = bcrypt.checkpw(
        data.password.encode("utf-8"),
        user.password.encode("utf-8")
    )

    if not password_correct:
        return {
            "success": False,
            "message": "Email hoặc mật khẩu không chính xác"
        }

    payload = {
        "sub": user.email,
        "role": user.role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30)
    }

    token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm="HS256"
    )

    return {
        "success": True,
        "access_token": token,
        "token_type": "bearer"
    }