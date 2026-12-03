from pydantic import BaseModel, Field


class Settings(BaseModel):
    command_timeout: float = Field(default=10.0, gt=0, le=300)
    reject_unknown_hosts: bool = True
