"""Minimal Chainlit app used as the product under test (held-out eval)."""
import chainlit as cl


@cl.on_chat_start
async def start():
    await cl.Message(content="held-out eval session ready").send()
