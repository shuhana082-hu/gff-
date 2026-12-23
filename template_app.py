import modal

image = modal.Image.debian_slim().pip_install("fastapi[standard]")
app = modal.App("my-site", image=image)


@app.function()
@modal.fastapi_endpoint()
def home():
    from fastapi.responses import HTMLResponse
    return HTMLResponse('<meta charset="utf-8"><h1>আমার সাইট চালু হয়েছে!</h1>')
