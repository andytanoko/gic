import argparse
import os
import requests


class SSFSClient:
    def __init__(self, base_url: str, token: str):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        # Over HTTPS the server rejects state-changing requests without a same-origin Referer.
        referer = self.base_url
        if referer.startswith("https://"):
            referer = referer.replace(":443", "", 1)
        self.session.headers.update({"Authorization": f"Bearer {token}", "Referer": f"{referer}/"})

    def _fetch_csrf(self) -> str:
        resp = self.session.get(f"{self.base_url}/csrf_token")
        resp.raise_for_status()
        token = resp.json()["csrf_token"]
        self.session.headers.update({"X-CSRFToken": token})
        return token

    def upload(self, filepath: str, password: str):
        self._fetch_csrf()
        with open(filepath, "rb") as f:
            resp = self.session.post(
                f"{self.base_url}/file_upload",
                files={"file": (os.path.basename(filepath), f)},
                data={"password": password},
            )
        resp.raise_for_status()
        print(resp.status_code, resp.json())

    def retrieve(self, filename: str, password: str):
        self._fetch_csrf()
        resp = self.session.post(
            f"{self.base_url}/file_retrieve/{filename}",
            data={"password": password},
        )
        resp.raise_for_status()
        print(resp.status_code, resp.json())

    def download(self, filename: str, output_path: str):
        resp = self.session.get(f"{self.base_url}/file_download/{filename}")
        resp.raise_for_status()
        with open(output_path, "wb") as f:
            f.write(resp.content)
        print(f"Saved to {output_path}")

    def list_files(self):
        resp = self.session.get(f"{self.base_url}/file_list")
        resp.raise_for_status()
        print(resp.status_code, resp.json())

    def delete(self, filename: str):
        self._fetch_csrf()
        resp = self.session.delete(f"{self.base_url}/file_delete/{filename}")
        resp.raise_for_status()
        print(resp.status_code, resp.json())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Secure File Storage System CLI")
    parser.add_argument("--url", default="http://127.0.0.1:5000", help="Server URL")
    parser.add_argument("--token", default="dev-local-token", help="GitHub OAuth token or dev-local-token")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_up = sub.add_parser("upload")
    p_up.add_argument("file")
    p_up.add_argument("-p", "--password", required=True)

    p_ret = sub.add_parser("retrieve")
    p_ret.add_argument("filename")
    p_ret.add_argument("-p", "--password", required=True)

    p_dl = sub.add_parser("download")
    p_dl.add_argument("filename")
    p_dl.add_argument("-o", "--output", required=True)

    sub.add_parser("list")

    p_del = sub.add_parser("delete")
    p_del.add_argument("filename")

    args = parser.parse_args()
    client = SSFSClient(args.url, args.token)

    if args.cmd == "upload":
        client.upload(args.file, args.password)
    elif args.cmd == "retrieve":
        client.retrieve(args.filename, args.password)
    elif args.cmd == "download":
        client.download(args.filename, args.output)
    elif args.cmd == "list":
        client.list_files()
    elif args.cmd == "delete":
        client.delete(args.filename)
