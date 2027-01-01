
from pydantic import BaseModel, EmailStr, Field
from typing import Literal

# User registration schema
class UserRegister(BaseModel):
    full_name: str = Field(
        ..., min_length=2, max_length=100
    )
    email: EmailStr
    password: str = Field(
        ..., min_length=8, max_length=128
    )


# User login schema
class UserLogin(BaseModel):
    email: EmailStr
    password: str


# User response schema
class UserResponse(BaseModel):
    id: int
    full_name: str
    email: EmailStr
    role: str
    is_active: bool

# Update user profile schema
class UserUpdate(BaseModel):
    full_name: str | None = Field(
        default=None,
        min_length=2,
        max_length=100
    )
    email: EmailStr | None = None

# Update user role schema (Admin only)
class UserRoleUpdate(BaseModel):
    role: Literal["admin", "analyst", "user"]

# Update user account status schema (Admin only)
class UserStatusUpdate(BaseModel):
    is_active: bool

# Token response schema
class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ForgotPasswordResponse(BaseModel):
    message: str

class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(
        ...,
        min_length=8,
        max_length=128
    )


class VerifyResetCodeRequest(BaseModel):
    email: EmailStr
    verification_code: str = Field(
        ...,
        min_length=6,
        max_length=6,
        pattern=r"^[0-9]{6}$"
    )
