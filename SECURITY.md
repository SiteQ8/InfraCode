# Security

## Report a vulnerability

Write to **Site@hotmail.com** with the subject `[SECURITY] InfraCode`, and please do not open an issue for it. Include the command or the file, the steps to see it, and what an attacker could gain. You will get a reply, and you will be credited unless you prefer not to be.

The latest version on the main branch is the one that gets fixes.

## How it protects what you give it

- The state and the vault are encrypted with AES-256-GCM once `INFRACODE_ENCRYPTION_KEY` is set. Without a key the state is plain JSON, and the vault does not open.
- The files in `.infracode` can be read by your user only.
- A value from the vault, or of a variable marked sensitive, does not reach the plan or the state.
- The web page listens on `127.0.0.1` and refuses requests that use another name for it. It has no sign in, so do not open it to a network.
- The scan reports passwords and keys that are written in a template.

## What it does not do

It has no accounts, no roles and no central log. The history says who applied what on this machine, and somebody who can write to the folder can change it.
