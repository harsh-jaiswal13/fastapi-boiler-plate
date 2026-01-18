from fastapi import APIRouter
task_router = APIRouter()

@task_router.post('/')
async def create():
    pass

@task_router.get('/{user_id}')
async def get():
    pass

@task_router.put('/{user_id}')
async def update():
    pass

@task_router.delete('/{user_id}')
async def delete():
    pass

@task_router.get('/{}')
async def getAll():
    pass
