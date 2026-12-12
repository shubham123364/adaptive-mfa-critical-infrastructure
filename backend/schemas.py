from pydantic import BaseModel, EmailStr, Field, model_validator

from backend.auth.password_policy import validate_password


class UserRegister(BaseModel):

    username: str = Field(
        min_length=4,
        max_length=100,
        pattern=r"^[a-zA-Z0-9_.-]+$"
    )

    email: EmailStr

    password: str = Field(
        min_length=12,
        max_length=128
    )

    @model_validator(mode="after")
    def check_password_policy(self):
        problems = validate_password(self.password, self.username, str(self.email))
        if problems:
            # Reported as a normal 422 validation error. The password itself
            # is never echoed back (see main.py validation handler).
            raise ValueError("; ".join(problems))
        return self


class UserLogin(BaseModel):

    username: str = Field(
        min_length=1,
        max_length=100
    )

    password: str = Field(
        min_length=1,
        max_length=128
    )


class UserResponse(BaseModel):

    id: int
    username: str
    email: EmailStr
    role: str
    is_active: bool

    model_config = {
        "from_attributes": True
    }


# --------------------------------------------------
# SESSION SCHEMAS
# --------------------------------------------------

class SessionUser(BaseModel):
    id: int
    username: str
    role: str | None


class CurrentUserResponse(BaseModel):
    status: str
    user: SessionUser
    session: dict


class SessionInfo(BaseModel):
    id: int
    authentication_method: str | None
    source_ip: str | None
    created_at: str | None
    last_seen_at: str | None
    expires_at: str
    revoked_at: str | None
    revoked_reason: str | None
    active: bool
    current: bool


class SessionListResponse(BaseModel):
    sessions: list[SessionInfo]


class StatusResponse(BaseModel):
    status: str
    message: str
