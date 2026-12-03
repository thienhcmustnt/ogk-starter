"""
Child Profile Management Endpoints (F4: 1 parent : n children : m devices):
- GET  /api/v1/children: List children authorized for the logged-in user
- POST /api/v1/children: Create a new child profile under the authenticated parent,
       automatically initializing a signed default 6-11 policy and optional `child-view` account.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

_PROJECT_ROOT = str(Path(__file__).resolve().parents[3])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from contracts.shared_schemas import PolicyConfigPayload, sign_policy_payload  # noqa: E402

from ..core.config import DATA_DIR, settings  # noqa: E402
from ..core.database import get_db  # noqa: E402
from ..core.security import (  # noqa: E402
    get_client_ip,
    get_current_user,
    hash_password,
    require_parent_csrf,
)
from ..models.domain import AuditLog, Child, Policy, User, utcnow  # noqa: E402
from ..schemas.payloads import ChildSummary  # noqa: E402

router = APIRouter(prefix="/api/v1/children", tags=["children"])


class CreateChildRequest(BaseModel):
    display_name: str = Field(..., min_length=1, max_length=120)
    age_group: str = Field(default="6-11", min_length=1, max_length=32)
    child_view_email: Optional[str] = Field(default=None, min_length=3, max_length=255)
    child_view_password: Optional[str] = Field(default=None, min_length=10, max_length=128)


class CreateChildResponse(BaseModel):
    child: ChildSummary
    policy_version: int
    child_view_email: Optional[str] = None


@router.get("", response_model=List[ChildSummary])
def list_children(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ChildSummary]:
    if current_user.role == "admin":
        rows = db.query(Child).order_by(Child.id.asc()).all()
    elif current_user.role == "parent":
        rows = db.query(Child).filter(Child.parent_id == current_user.id).order_by(Child.id.asc()).all()
    elif current_user.role == "child-view" and current_user.linked_child_id is not None:
        rows = db.query(Child).filter(Child.id == current_user.linked_child_id).all()
    else:
        rows = []
    return [ChildSummary(id=c.id, display_name=c.display_name, age_group=c.age_group) for c in rows]


@router.post("", response_model=CreateChildResponse, status_code=status.HTTP_201_CREATED)
def create_child(
    body: CreateChildRequest,
    request: Request,
    current_user: User = Depends(require_parent_csrf),
    db: Session = Depends(get_db),
) -> CreateChildResponse:
    cv_email = body.child_view_email.strip().lower() if body.child_view_email else None
    if cv_email:
        if not body.child_view_password:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="child_view_password (>=10 chars) is required when child_view_email is provided",
            )
        if db.query(User).filter(User.email == cv_email).first() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email for child-view account already exists",
            )

    child = Child(
        parent_id=current_user.id,
        display_name=body.display_name.strip(),
        age_group=body.age_group.strip(),
    )
    db.add(child)
    db.commit()
    db.refresh(child)

    # Initialize signed default 6-11 policy for the new child
    tpl = json.loads((DATA_DIR / "default_policy_6_11.json").read_text(encoding="utf-8"))
    tpl.pop("profile_name", None)
    tpl["child_id"] = child.id
    tpl["version"] = 1
    policy_obj = PolicyConfigPayload.model_validate(tpl)
    canonical_json = json.dumps(
        policy_obj.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    policy_row = Policy(
        child_id=child.id,
        version=1,
        config_json=canonical_json,
        signature=sign_policy_payload(policy_obj, settings.policy_hmac_master_key),
        updated_by_user_id=current_user.id,
        updated_at=utcnow(),
    )
    db.add(policy_row)

    created_cv_email: Optional[str] = None
    if cv_email and body.child_view_password:
        db.add(
            User(
                email=cv_email,
                full_name=f"{child.display_name} (Chế độ minh bạch)",
                password_hash=hash_password(body.child_view_password),
                role="child-view",
                linked_child_id=child.id,
            )
        )
        created_cv_email = cv_email

    db.add(
        AuditLog(
            child_id=child.id,
            actor_user_id=current_user.id,
            actor_label=current_user.email,
            action="CHILD_PROFILE_CREATED",
            ip_address=get_client_ip(request),
            new_value_json=json.dumps(
                {"child_id": child.id, "display_name": child.display_name, "age_group": child.age_group},
                ensure_ascii=False,
            ),
        )
    )
    db.commit()

    return CreateChildResponse(
        child=ChildSummary(id=child.id, display_name=child.display_name, age_group=child.age_group),
        policy_version=1,
        child_view_email=created_cv_email,
    )
