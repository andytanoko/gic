# Step-by-step access instructions

The screenshots use the local development login. With GitHub OAuth configured, opening the application takes you to GitHub to sign in instead of showing the form in step 2.

1. Set up `.env` and start the application as described in the [README](../../README.md#setup), then open <http://127.0.0.1:5000/>.
2. Sign in.

   ![Local development login](./01_login.png)

3. Choose a file, enter an encryption password, and select **Upload & Encrypt**. The file is not scanned for malware.

   ![File uploaded and listed](./02_uploaded.png)

4. Enter the same password next to the file and select **Decrypt**. The file then appears under **Ready to Download**, where you can select **Download**.

   ![File decrypted and ready to download](./03_landing_page.png)

5. Select **Delete** to remove a file, or **Logout & Purge Decrypted** to end the session and remove decrypted copies.

## Where files are stored on the server

For an upload named `test.txt`:

```text
app/
  upload_files/<github-user-id>/encrypted_test.txt
  decrypted_file/<github-user-id>/test.txt          (until deleted or logout)
```
