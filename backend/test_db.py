
import asyncio
from sqlalchemy import text
from app.db.session import engine

async def test():
    try:
        async with engine.connect() as conn:
            result = await conn.execute(text("SELECT 1"))
            print("Database connected:", result.scalar())
    except Exception as e:
        print("Database error:", e)
    finally:
        await engine.dispose()

asyncio.run(test())
