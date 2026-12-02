import numpy as np
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Request, Depends, HTTPException, status
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.config import settings
from app.models.user import User
from app.models.biometric import BiometricCredential
from app.schemas.biometric import (
    LivenessChallengeInit,
    LivenessChallengeResponse,
    LivenessFrameEvaluation,
    LivenessStepResult,
    BiometricEnrollRequest,
    BiometricVerifyLoginRequest,
    BiometricMatchResult
)
from app.biometrics.detector import face_detector
from app.biometrics.recognizer import face_recognizer
from app.biometrics.liveness import liveness_engine
from app.security.auth import (
    create_user_session,
    hash_password,
    log_audit_event
)

biometrics_api_router = APIRouter(prefix="/api/biometric", tags=["Biometrics & Computer Vision"])

@biometrics_api_router.post("/detect")
def detect_face_in_frame(payload: dict):
    """
    Real-time face detection for the scanner HUD overlay.
    Returns bounding box and 5 facial landmarks for rendering on video canvas.
    """
    frame_b64 = payload.get("frame_base64")
    if not frame_b64:
        return {"face_detected": False, "detections": []}

    img = face_detector.decode_base64_image(frame_b64)
    if img is None:
        return {"face_detected": False, "detections": []}

    detections = face_detector.detect(img)
    clean_detections = []
    for d in detections:
        clean_detections.append({
            "bbox": d["bbox"],
            "landmarks": d["landmarks"],
            "score": round(d["score"], 3)
        })

    return {
        "face_detected": len(clean_detections) > 0,
        "count": len(clean_detections),
        "detections": clean_detections
    }

@biometrics_api_router.post("/liveness/start", response_model=LivenessChallengeResponse)
def start_liveness_challenge(payload: LivenessChallengeInit):
    """Initializes a new dynamic active liveness session."""
    session = liveness_engine.create_challenge(email=payload.email, purpose=payload.purpose)
    return {
        "challenge_id": session.challenge_id,
        "steps": session.steps,
        "total_steps": len(session.steps),
        "expires_in_seconds": settings.LIVENESS_CHALLENGE_TIMEOUT
    }

@biometrics_api_router.post("/liveness/evaluate", response_model=LivenessStepResult)
def evaluate_liveness_frame(payload: LivenessFrameEvaluation):
    """Evaluates a live video frame against the current active challenge step."""
    result = liveness_engine.evaluate_frame(
        challenge_id=payload.challenge_id,
        current_step_idx=payload.current_step,
        frame_base64=payload.frame_base64
    )
    return result

@biometrics_api_router.post("/enroll")
def enroll_face_biometrics(
    payload: BiometricEnrollRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Biometric Face Enrollment:
    1. Verifies completed active liveness challenge.
    2. Takes multiple valid face samples.
    3. Runs SFace CNN deep feature extraction.
    4. Computes high-quality 128-dimensional template vector.
    5. Saves template in biometric database and associates with user.
    """
    # 1. Validate liveness challenge session
    session = liveness_engine.get_session(payload.challenge_id)
    if not session or not session.completed:
        raise HTTPException(
            status_code=400,
            detail="Active liveness verification must be successfully completed before enrollment."
        )

    # 2. Lookup or create User
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    if not user:
        # Create user if registering via unified biometric wizard
        user = User(
            email=email,
            full_name=payload.full_name.strip(),
            hashed_password=hash_password(payload.password) if payload.password else None,
            role="user",
            selected_demo=payload.selected_demo,
            is_active=True,
            is_verified=True
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    # 3. Extract embeddings from sample frames
    extracted_embeddings = []
    for frame_b64 in payload.sample_frames:
        img = face_detector.decode_base64_image(frame_b64)
        if img is not None:
            dets = face_detector.detect(img)
            if dets and len(dets) == 1:
                emb = face_recognizer.extract_feature(img, dets[0]["raw_face"])
                if emb is not None:
                    extracted_embeddings.append(emb)

    # Also include best embedding captured during active liveness
    if session.best_embedding is not None:
        extracted_embeddings.append(session.best_embedding)

    if not extracted_embeddings:
        raise HTTPException(
            status_code=400,
            detail="Could not extract high-quality facial features from the provided samples. Please ensure good lighting and face camera directly."
        )

    # 4. Generate composite 128-d template (mean vector normalized to unit L2 norm)
    stacked = np.array(extracted_embeddings)
    mean_vector = np.mean(stacked, axis=0).astype(np.float32)
    norm = np.linalg.norm(mean_vector)
    if norm > 0:
        template_embedding = mean_vector / norm
    else:
        template_embedding = extracted_embeddings[0]

    b64_template = face_recognizer.serialize_embedding(template_embedding)

    # 5. Store Biometric Credential
    existing_bio = db.query(BiometricCredential).filter(BiometricCredential.user_id == user.id).first()
    if existing_bio:
        existing_bio.embedding_vector = b64_template
        existing_bio.sample_count = len(extracted_embeddings)
        existing_bio.quality_score = 0.96
        existing_bio.updated_at = datetime.utcnow()
        existing_bio.is_active = True
    else:
        bio_record = BiometricCredential(
            user_id=user.id,
            embedding_vector=b64_template,
            model_name="OpenCV YuNet + SFace CNN",
            model_version="v1.0",
            embedding_dim=128,
            quality_score=0.96,
            sample_count=len(extracted_embeddings),
            is_active=True
        )
        db.add(bio_record)

    log_audit_event(
        db,
        event_type="BIOMETRIC_ENROLLED",
        status="SUCCESS",
        user_id=user.id,
        request=request,
        details={"samples": len(extracted_embeddings), "model": "SFace-128d"}
    )
    db.commit()

    # Automatically create user login session after enrollment
    raw_token = create_user_session(db, user, request, auth_method="face_enrollment")
    response = JSONResponse(content={
        "status": "success",
        "message": "Face biometric template successfully created and enrolled!",
        "user": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name
        }
    })
    response.set_cookie(
        key="sl_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=7 * 24 * 3600
    )
    return response

@biometrics_api_router.post("/verify-login", response_model=BiometricMatchResult)
def verify_face_login(
    payload: BiometricVerifyLoginRequest,
    request: Request,
    db: Session = Depends(get_db)
):
    """
    Biometric Face Authentication:
    1. Checks active liveness challenge completion (liveness alone NEVER authenticates).
    2. Retrieves user's enrolled biometric template.
    3. Detects face in live camera frame using YuNet.
    4. Extracts 128-d deep feature embedding using SFace CNN.
    5. Calculates cosine similarity / distance against stored template.
    6. If match -> authenticates user, establishes session.
    7. If mismatch -> strictly rejects authentication.
    """
    # 1. Verify liveness challenge completion
    session = liveness_engine.get_session(payload.challenge_id)
    if not session or not session.completed:
        log_audit_event(
            db,
            event_type="LIVENESS_FAILED",
            status="FAILURE",
            request=request,
            details={"email": payload.email, "reason": "incomplete_challenge"}
        )
        db.commit()
        raise HTTPException(
            status_code=400,
            detail="Liveness challenge was not completed. Real-time liveness is strictly required."
        )

    # 2. Retrieve user and enrolled template
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email, User.is_active == True).first()
    if not user:
        log_audit_event(
            db,
            event_type="LOGIN_FAILED",
            status="FAILURE",
            request=request,
            details={"email": email, "reason": "user_not_found"}
        )
        db.commit()
        raise HTTPException(
            status_code=404,
            detail="User account not found or disabled."
        )

    bio = db.query(BiometricCredential).filter(
        BiometricCredential.user_id == user.id,
        BiometricCredential.is_active == True
    ).first()
    if not bio:
        raise HTTPException(
            status_code=400,
            detail="No biometric face template enrolled for this account. Please enroll your face first."
        )

    enrolled_embedding = face_recognizer.deserialize_embedding(bio.embedding_vector)
    if enrolled_embedding is None:
        raise HTTPException(
            status_code=500,
            detail="Corrupted biometric template. Please re-enroll."
        )

    # 3. Decode live frame and detect face
    img = face_detector.decode_base64_image(payload.frame_base64)
    if img is None:
        raise HTTPException(status_code=400, detail="Invalid video frame received.")

    detections = face_detector.detect(img)
    if not detections:
        # Check if session cached a high-quality embedding during liveness
        if session.best_embedding is not None:
            live_embedding = session.best_embedding
        else:
            raise HTTPException(status_code=400, detail="No face detected in live verification frame.")
    else:
        live_embedding = face_recognizer.extract_feature(img, detections[0]["raw_face"])
        if live_embedding is None and session.best_embedding is not None:
            live_embedding = session.best_embedding

    if live_embedding is None:
        raise HTTPException(status_code=400, detail="Unable to extract deep facial features from current frame.")

    # 4. Compare embeddings with SFace CNN cosine similarity
    is_match, cosine_dist, confidence = face_recognizer.match(enrolled_embedding, live_embedding)

    if not is_match:
        log_audit_event(
            db,
            event_type="FACE_MISMATCH",
            status="FAILURE",
            user_id=user.id,
            request=request,
            details={
                "email": user.email,
                "cosine_distance": cosine_dist,
                "threshold": settings.BIOMETRIC_SIMILARITY_THRESHOLD,
                "confidence": confidence
            }
        )
        db.commit()
        return BiometricMatchResult(
            authenticated=False,
            email=user.email,
            full_name=user.full_name,
            similarity_score=round(1.0 - cosine_dist, 4),
            distance=cosine_dist,
            threshold=settings.BIOMETRIC_SIMILARITY_THRESHOLD,
            confidence_percentage=confidence,
            message="Face does not match enrolled identity.",
            redirect_url=None
        )

    # 5. Success: Face matched and liveness verified!
    raw_token = create_user_session(db, user, request, auth_method="face_recognition")
    log_audit_event(
        db,
        event_type="LOGIN_SUCCESS",
        status="SUCCESS",
        user_id=user.id,
        request=request,
        details={
            "method": "biometric_face_recognition",
            "cosine_distance": cosine_dist,
            "confidence": confidence
        }
    )
    db.commit()

    # Determine redirect url if return_to or oauth flow exists
    return_to = request.query_params.get("return_to", "/dashboard")

    result = BiometricMatchResult(
        authenticated=True,
        email=user.email,
        full_name=user.full_name,
        similarity_score=round(1.0 - cosine_dist, 4),
        distance=cosine_dist,
        threshold=settings.BIOMETRIC_SIMILARITY_THRESHOLD,
        confidence_percentage=confidence,
        message="Identity verified successfully.",
        redirect_url=return_to
    )

    # Return with cookie set
    json_resp = JSONResponse(content=result.model_dump())
    json_resp.set_cookie(
        key="sl_session",
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=False,
        max_age=7 * 24 * 3600
    )
    return json_resp
