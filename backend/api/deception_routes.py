from fastapi import APIRouter

from backend.response_engine.deception_fabric import create_deception_assets

router = APIRouter()


@router.post("/deception/create-assets")
def create_assets():
    return create_deception_assets()