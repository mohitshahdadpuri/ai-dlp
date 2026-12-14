# Host the AI-DLP API on Google Cloud

## In plain English

The AI-DLP API is the small service that the browser extension contacts to check
text, inspect uploaded files, and retrieve policy settings. Google Cloud Run can
run this Node.js service and give it a secure HTTPS address. You do not need to
manage a virtual machine.

This guide is for a **demo or evaluation deployment**. The current project is a
proof of concept, not a production-ready service for real confidential data.
Read the important limitations below before putting real users or information
on it.

## Important before you start

- **The service will be internet-accessible for the extension to reach it.**
  The current API does not authenticate normal scan requests. Anyone who finds
  the address could send requests to it. Do not send real personal, customer, or
  confidential information to a demo deployment.
- **File uploads are not virus-scanned.** The server checks a file's name and
  extension only; it has no virus scanner. With the default policy, a file the
  extension could not scan still goes in, marked as not scanned. Do not treat
  this setup as virus protection.
- **Cloud Run’s local disk is temporary.** Uploaded files, saved history, and
  policy changes stored in local files may disappear when Cloud Run replaces an
  instance. Different instances may not see the same files. Durable storage
  needs to be added separately.
- **Set a spending budget and alert** in Google Cloud before leaving a service
  running. A budget alert sends a warning; it does not automatically cap costs.

For production, first have an engineer add request authentication for scan
requests, durable storage, and a real file scanner.
The deployment steps below do not add those protections.

## What you need

- A Google account and a Google Cloud project with billing enabled.
- This project pushed to a GitHub repository that you can connect to Google
  Cloud.
- Permission to create Cloud Run services and connect a source repository.

## Create the demo service

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and select
   the project where you want to run the API.
2. Open **Cloud Run** and choose **Create service**.
3. Choose the option to deploy from a source repository. If prompted, enable
   the Cloud Run and Cloud Build services, then connect the GitHub repository
   containing this project.
4. Choose the repository and the branch you want to deploy.
5. Set the source directory to:

   `ai-dlp-server`

   This is important: the API lives in a subfolder, not at the top level of the
   repository.
6. Give the service a clear name, such as `ai-dlp-api`, and choose a Google
   Cloud region near the people who will try the demo.
7. Leave the build settings on automatic detection. The folder contains a
   Node.js package file and a start command, so Cloud Build can build and start
   the API.
8. Under **Variables**, add `AIDLP_ADMIN_USER`, `AIDLP_ADMIN_PASS` (a long,
   unique password) and `AIDLP_SESSION_SECRET` (a separate random value) so the
   admin console can sign in, and `AIDLP_INGEST_TOKEN` (another random value)
   so the extensions can write to the audit log. Without them the console
   sign-in and the audit log stay switched off. See `ai-dlp-server/README.md`.
9. For a demo, allow public access so the browser extension can reach the API.
   This makes the service internet-accessible and is **not safe for real
   sensitive data** with the current API.
10. Choose **Create** or **Deploy**. The first build can take a few minutes.

When deployment finishes, Cloud Run shows the service URL. It should begin
with `https://`. Keep that address handy.

## Check that it is running

1. Add `/health` to the end of the service URL and open it in a browser. For
   example: `https://YOUR-SERVICE-URL/health`
2. A running service returns a small status response. Its `scanner` entry
   always shows `available: false`, because the server checks file names only.
3. In the browser extension, open its toolbar popup and find **DLP server**.
   Paste the service URL (without `/health`), choose **Test connection**, and
   then save it if the test succeeds. Enter the `AIDLP_INGEST_TOKEN` value as
   the **Audit key**.
4. Try the demo with non-sensitive sample text. Do not use real confidential
   data, and do not assume file uploads have been virus-scanned.

## If something goes wrong

- **The build fails:** Check that the selected source directory is exactly
  `ai-dlp-server` and review the build logs shown by Cloud Run.
- **The health page does not load:** Check the Cloud Run deployment logs. A
  successful deployment should have a service URL and a healthy running
  instance.
- **The extension cannot connect:** Confirm that you pasted the HTTPS service
  URL, that you selected public access for this demo, and that the extension
  saved the URL.
- **The scanner says it is unavailable:** This is expected. The server has no
  virus scanner. A healthy `/health` response only means the API is running.
- **Nothing shows in the audit log:** Check that `AIDLP_INGEST_TOKEN` is set on
  the service and that the same value is in the extension's **Audit key**.

## Stop the demo when you are finished

In the Cloud Run service page, choose **Delete** to remove the service. Also
review the Google Cloud project’s billing page and budget alerts. Deleting the
service does not necessarily remove other resources created during setup.

## Production-readiness checklist

Before using this API with real users or sensitive information, arrange for an
engineer to:

- Require authentication for scan and file-upload requests, not only policy
  changes.
- Configure and verify malware scanning, with uploads rejected if scanning
  cannot run.
- Store files, history, and policy data in managed durable storage instead of
  Cloud Run's temporary local disk.
- Review data retention, access permissions, privacy notices, and logging.
- Test the browser extension and API together using the intended authentication
  and deployment setup.
