"""Minimal Gradio app used as the product under test (held-out eval)."""
import gradio as gr


def echo(value):
    return str(value)[:200]


with gr.Blocks() as demo:
    inp = gr.File(label="drop a file or url")
    out = gr.Textbox(label="echo")
    inp.change(echo, inputs=inp, outputs=out)

if __name__ == "__main__":
    demo.queue(max_size=8).launch(server_name="0.0.0.0", server_port=7860)
