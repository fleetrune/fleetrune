---
title: "Get access to FleetRune Cloud"
description: "Accept the invitation, choose a password, turn on two-step login, keep the recovery codes and get back in after losing a phone."
weight: 10
---

# Get access to FleetRune Cloud

Accounts are by invitation only. Nobody can sign up on their own, and the
sign-up page says so.

## Accept the invitation

The email is called "Join *workspace* on FleetRune Cloud". It says who invited
you and with which role, admin or analyst ([roles](set-up.md#roles)). **The link
works once and expires after 7 days.** If it has expired or was used, the page
says *Invitation not valid*: ask an admin of the workspace to send it again.

- **No account yet.** The page *Join workspace* asks for your name and a password
  of at least 12 characters, twice. Choose *Create account and join*. This also
  confirms your email address, because the invitation was sent to it.
- **You already have an account for this address**, in another workspace. Choose
  *Sign in*, sign in, open the link again and choose *Join workspace*.
- **Signed in with another address.** The page says *Different account*. Sign out,
  open the link again and sign in with the invited address.

Your name appears on reviews, reports and the audit log. If the workspace
requires two-step login, the next page is its setup, and you see nothing else
until it is done.

## Sign in

Open `https://cloud.fleetrune.com/login` and enter the email and password.
*Keep me signed in* keeps this browser signed in after it closes. With two-step
login, the next page asks for the six-digit code from your authenticator app.

**Forgot password?** on the sign-in page sends a link to choose a new one. It works
for 60 minutes. The page says the same whether or not the address has an account.
The new password signs you out everywhere. It does not turn off two-step login.

## Turn on two-step login

Do it on the first day. With two-step login, a stolen password is not enough to
sign in. An admin can [require it for everyone](set-up.md#require-two-step-login).

1. Open the menu behind your initials at the top right and choose *Profile and
   password*. The page is called **Your account**.
2. Under **Two-step login**, choose *Set up two-step login*.
3. In an authenticator app on your phone, add an account and scan the QR code. If
   you cannot scan it, enter the key that is written below it and choose "time
   based" if the app asks. Anyone who has the code or the key can make your codes:
   do not share them.
4. Enter the code from the app and your current password, and choose *Turn on
   two-step login*. You are signed out on every other device.
5. The next page shows **8 recovery codes, once**. Cloud stores only a hash of
   each, so nobody can show them again. Save them somewhere other than your
   phone, such as a password manager, then choose *I have saved them*.

A code from the app works once. **After 5 wrong codes, the second step of your
account is locked for 15 minutes.** A recovery code still works during the lock.

You get an email when two-step login is turned on, moved, turned off or locked, and
when recovery codes are replaced. If you did not expect one, change your password at
once: a lock means that someone entered it correctly.

## Recovery codes

Each recovery code signs you in once, in place of a code from the app: choose
*Use a recovery code* on the two-step page. **Your account** shows how many are
left, such as "Recovery codes left: 6 of 8". *New recovery codes* makes 8 new ones
after your password. The old ones stop working at once.

## A new or lost phone

| Situation | What to do |
| --- | --- |
| New phone, the old one still works | **Your account**, *Move to a new device*. Set up the new phone as above. The old app and the old recovery codes stop working when you finish, and you get 8 new codes. |
| Phone lost, you have recovery codes | Sign in with the password and a recovery code. Then *Move to a new device* on **Your account**. |
| Phone and recovery codes both lost | Write to support@fleetrune.com from the address of your account. Support confirms who you are in a way it already knew before your request, not by answering the email. It then turns two-step login off for your account and ends all your sessions. You get an email, and the audit log of each of your workspaces records it. Sign in with the password and set it up again. |
| **Your account** says "Your authenticator app no longer works" | The key stored for the app can no longer be read. Sign in with recovery codes and choose *Move to a new device*. Setting up the same phone again is fine. |

**Workspace admins cannot reset two-step login for a member**: an account can
belong to several workspaces, and one of them must not be able to open the others.

To turn two-step login off, choose *Turn off* on **Your account** and enter your
password. Your recovery codes are deleted. It stays on while a workspace you
belong to requires it.

## Your account

**Your account** also has:

- **Profile**: your name.
- **Email**: a new address gets a confirmation link that works once, for 24 hours.
  Until it is used, the old address stays yours, and it is told of the change.
- **Password**: at least 12 characters. A new password signs out your other
  sessions.
- **Delete account**: see [delete your account](audit-and-data.md#delete-your-account).

If you are a member of several workspaces, the same menu at the top right lists
them under *Switch workspace*. To leave one, choose *Leave workspace* in
**Settings** and enter your password. The last admin of a workspace cannot leave
it.
