
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from datetime import datetime, timedelta, timezone
import jwt
import secrets
import hashlib
import hmac

from app.database import get_db
from app.models.user import User
from app.models.password_reset import PasswordResetToken

from app.schemas.user import (
    UserRegister,
    UserResponse,
    UserLogin,
    TokenResponse,
    ForgotPasswordRequest,
    ForgotPasswordResponse,
    VerifyResetCodeRequest,
    ResetPasswordRequest
)

from app.utils.security import (
    hash_password,
    verify_password,
    create_access_token
)

from app.config import (
    JWT_SECRET_KEY,
    JWT_ALGORITHM,
    RESET_CODE_EXPIRE_MINUTES
)

from app.services.email_service import send_verification_email


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)

security = HTTPBearer()

MAX_RESET_ATTEMPTS = 5
RESET_AUTH_TOKEN_EXPIRE_MINUTES = 10


# Get currently logged-in user
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    token = credentials.credentials

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        email = payload.get("sub")

        if email is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication token"
            )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )

    user = db.query(User).filter(
        User.email == email
    ).first()

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive"
        )

    return user


# 1. User Registration
@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED
)
def register_user(
    user_data: UserRegister,
    db: Session = Depends(get_db)
):
    existing_user = db.query(User).filter(
        User.email == user_data.email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered"
        )

    hashed_password = hash_password(user_data.password)

    new_user = User(
        full_name=user_data.full_name,
        email=user_data.email,
        hashed_password=hashed_password,
        role="user",
        is_active=True
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {
        "id": str(new_user.id),
        "full_name": new_user.full_name,
        "email": new_user.email,
        "role": new_user.role,
        "is_active": new_user.is_active
    }


# 2. User Login
@router.post("/login", response_model=TokenResponse)
def login_user(
    user_data: UserLogin,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(
        User.email == user_data.email
    ).first()

    if not user or not verify_password(
        user_data.password,
        user.hashed_password
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive"
        )

    access_token = create_access_token({
        "sub": user.email,
        "user_id": user.id,
        "role": user.role
    })

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


# 3. Get current logged-in user
@router.get("/me", response_model=UserResponse)
def get_me(
    current_user: User = Depends(get_current_user)
):
    return {
        "id": str(current_user.id),
        "full_name": current_user.full_name,
        "email": current_user.email,
        "role": current_user.role,
        "is_active": current_user.is_active
    }


# 4. Forgot Password
@router.post(
    "/forgot-password",
    response_model=ForgotPasswordResponse
)
def forgot_password(
    data: ForgotPasswordRequest,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(
        User.email == data.email
    ).first()

    if user:

        # Generate secure 6-digit verification code
        verification_code = f"{secrets.randbelow(1000000):06d}"

        # Hash verification code
        token_hash = hashlib.sha256(
            verification_code.encode()
        ).hexdigest()

        # Set verification code expiry
        expiry = datetime.now(
            timezone.utc
        ).replace(tzinfo=None) + timedelta(
            minutes=RESET_CODE_EXPIRE_MINUTES
        )

        # Invalidate previous reset requests
        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.is_used == False
        ).update({
            "is_used": True,
            "reset_token_used": True
        })

        # Save new verification code
        reset_record = PasswordResetToken(
            user_id=user.id,
            token_hash=token_hash,
            expires_at=expiry
        )

        db.add(reset_record)
        db.commit()
        db.refresh(reset_record)

        # Send verification code through Gmail
        try:
            send_verification_email(
                user.email,
                verification_code
            )

        except Exception as e:

            reset_record.is_used = True
            db.commit()

            print("Password reset email delivery failed.")
            print("Error type:", type(e).__name__)

    return {
        "message": (
            "If an account exists with this email, "
            "password reset instructions will be sent."
        )
    }


# 5. Verify Password Reset Code
@router.post("/verify-reset-code")
def verify_reset_code(
    data: VerifyResetCodeRequest,
    db: Session = Depends(get_db)
):

    # Find user
    user = db.query(User).filter(
        User.email == data.email
    ).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification code or email"
        )

    # Find latest unused reset request
    reset_record = db.query(PasswordResetToken).filter(
        PasswordResetToken.user_id == user.id,
        PasswordResetToken.is_used == False
    ).order_by(
        PasswordResetToken.id.desc()
    ).first()

    if not reset_record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired verification code"
        )

    # Check expiry
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if reset_record.expires_at <= now:
        reset_record.is_used = True
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has expired"
        )

    # Check maximum attempts
    if reset_record.attempt_count >= MAX_RESET_ATTEMPTS:
        reset_record.is_used = True
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Maximum verification attempts exceeded"
        )

    # Prevent repeated verification
    if reset_record.is_verified:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Verification code has already been used"
        )

    # Hash submitted verification code
    code_hash = hashlib.sha256(
        data.verification_code.encode()
    ).hexdigest()

    # Compare submitted code with stored hash
    if not hmac.compare_digest(
        reset_record.token_hash,
        code_hash
    ):

        reset_record.attempt_count += 1

        if reset_record.attempt_count >= MAX_RESET_ATTEMPTS:
            reset_record.is_used = True
            db.commit()

            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Maximum verification attempts exceeded"
            )

        remaining_attempts = (
            MAX_RESET_ATTEMPTS - reset_record.attempt_count
        )

        db.commit()

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Invalid verification code. "
                f"{remaining_attempts} attempts remaining."
            )
        )

    # Verification successful
    reset_record.is_verified = True

    # Generate separate secure reset authorization token
    reset_authorization_token = secrets.token_urlsafe(32)

    # Store only its hash
    reset_record.reset_token_hash = hashlib.sha256(
        reset_authorization_token.encode()
    ).hexdigest()

    # Set authorization token expiry to 10 minutes
    reset_record.reset_token_expires_at = (
        now + timedelta(
            minutes=RESET_AUTH_TOKEN_EXPIRE_MINUTES
        )
    )

    reset_record.reset_token_used = False

    db.commit()

    return {
        "message": "Verification successful.",
        "reset_token": reset_authorization_token,
        "expires_in_minutes": RESET_AUTH_TOKEN_EXPIRE_MINUTES
    }


# 6. Reset Password
@router.post("/reset-password")
def reset_password(
    data: ResetPasswordRequest,
    db: Session = Depends(get_db)
):

    # Hash submitted reset authorization token
    token_hash = hashlib.sha256(
        data.token.encode()
    ).hexdigest()

    # Find verified reset authorization
    reset_record = db.query(PasswordResetToken).filter(
        PasswordResetToken.reset_token_hash == token_hash,
        PasswordResetToken.is_verified == True,
        PasswordResetToken.reset_token_used == False,
        PasswordResetToken.is_used == False
    ).first()

    if not reset_record:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or already used reset token"
        )

    # Check authorization token expiry
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if (
        reset_record.reset_token_expires_at is None
        or reset_record.reset_token_expires_at <= now
    ):
        reset_record.reset_token_used = True
        reset_record.is_used = True
        db.commit()

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password reset authorization has expired"
        )

    # Find associated user
    user = db.query(User).filter(
        User.id == reset_record.user_id
    ).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Update password
    user.hashed_password = hash_password(
        data.new_password
    )

    # Invalidate authorization and verification code
    reset_record.reset_token_used = True
    reset_record.is_used = True

    db.commit()

    return {
        "message": "Password has been reset successfully"
    }
