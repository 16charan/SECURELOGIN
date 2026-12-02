from typing import List, Optional, Dict, Any, Literal
from pydantic import BaseModel, Field

class LivenessChallengeInit(BaseModel):
    email: Optional[str] = None
    purpose: str = Field("login", description="'login', 'enroll', or 'oauth'")

class LivenessChallengeResponse(BaseModel):
    challenge_id: str
    steps: List[Dict[str, Any]]
    total_steps: int
    expires_in_seconds: int

class LivenessFrameEvaluation(BaseModel):
    challenge_id: str
    current_step: int
    frame_base64: str

class LivenessStepResult(BaseModel):
    step_passed: bool
    current_step: int
    next_step: Optional[int] = None
    all_challenges_passed: bool
    feedback: str
    face_detected: bool
    landmarks_detected: bool
    face_box: Optional[List[int]] = None
    yaw_ratio: Optional[float] = None

class BiometricEnrollRequest(BaseModel):
    challenge_id: str
    email: str
    full_name: str
    password: Optional[str] = None
    selected_demo: Literal["student", "employee", "vault"]
    sample_frames: List[str] = Field(..., min_length=1, description="Frames captured during successful liveness")

class BiometricVerifyLoginRequest(BaseModel):
    challenge_id: str
    email: str
    frame_base64: str

class BiometricMatchResult(BaseModel):
    authenticated: bool
    email: str
    full_name: str
    similarity_score: float
    distance: float
    threshold: float
    confidence_percentage: float
    message: str
    redirect_url: Optional[str] = None
