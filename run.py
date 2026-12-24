from app import create_app
from app.utils import CsrfHeaderRequestHandler

app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, request_handler=CsrfHeaderRequestHandler)
