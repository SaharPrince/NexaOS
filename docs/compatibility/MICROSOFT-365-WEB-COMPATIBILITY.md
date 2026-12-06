# Microsoft 365 web compatibility test plan

## Why this is a separate test track

Microsoft 365 for the web runs in a Linux browser. It does not run through Wine,
so a successful browser test must not be reported as a Windows desktop-app
compatibility pass.

The current Microsoft 365 app entry point is
https://m365.cloud.microsoft/apps. The available web apps and capabilities
depend on the signed-in account and its entitlements.

## Safe test layers

### 1. Unauthenticated browser smoke

A browser-level CI check may validate that the Microsoft 365 entry page is
reachable, redirects to a Microsoft-owned sign-in/app surface, and renders
without a browser crash. It must not submit credentials, automate account
creation, or claim that Word, Excel, or PowerPoint editing works.

This is only a network and browser-shell check. It is not an editor test.

### 2. Authenticated interactive app checks

Full editing validation must be performed interactively in a browser on NexaOS
using the tester's own Microsoft account. Credentials, session cookies, MFA
codes, recovery details, and personal documents must never be stored in this
repository or GitHub Actions secrets for this smoke suite.

Use newly created, disposable documents containing no personal or school data:

- **Word for the web:** create a document, type a fixed test sentence, wait for
  the save indicator, reload the document, and verify the sentence remains.
- **Excel for the web:** enter 7 in A1 and 5 in A2; enter the SUM formula
  =SUM(A1:A2) in A3; verify that A3 displays 12, save, reload, and verify
  again.
- **PowerPoint for the web:** create a blank presentation, add a slide with a
  fixed test title, wait for saving, reload, and verify the slide remains.
- **OneDrive:** optionally upload and download a disposable text file, then
  delete the test copy.

Record the browser name/version, desktop session, GPU acceleration setting,
network result, app, and pass/fail result. Keep failures separated into
browser-rendering, sign-in/session, save/sync, keyboard/input, and network
categories so a service outage is not misdiagnosed as a Wine regression.

## Desktop Microsoft Office is a different compatibility target

Installed Microsoft 365 desktop applications are a separate Wine/Proton
investigation. Their installer, account activation, update services, COM
integration, and licensing path need a dedicated compatibility assessment
before attempting installation. A Microsoft 365 web pass does not imply that
the desktop Office suite works under Wine.
