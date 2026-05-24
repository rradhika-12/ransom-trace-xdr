from fastapi import APIRouter

from backend.response_engine.shadow_execution import create_shadow_environment

router = APIRouter()


@router.post("/shadow/create-environment")
def create_shadow():
    return create_shadow_environment()