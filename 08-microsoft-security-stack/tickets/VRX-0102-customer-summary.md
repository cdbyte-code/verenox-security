# Security incident summary: Maya Patel's Microsoft 365 account

**To:** Maya Patel; Finance manager
**From:** Verenox Security Operations
**Reference:** VRX-0102
**Status:** Contained

> Lab exercise: this summary describes a simulated incident in the Verenox lab tenant.

## What happened

On 18 December, between about 6:20 and 7:00 PM, someone used Maya's account from a phone and network she doesn't normally use. While signed in, they made three changes:

- They created a hidden email rule. Any message mentioning "invoice" or "payment" went straight to a folder called RSS Feeds and was marked as read, so Maya would never see it.
- They added their own phone to her account, so they could pass the extra sign-in check (MFA) in the future.
- They gave an app permission to keep reading her profile.

## What it means for you

This is the usual set-up for **invoice fraud**. Hiding payment emails lets an attacker send a fake "our bank details have changed" message to Finance or to a supplier, then keep any replies out of sight. We found no sign that money was moved. However, payment emails sent or received between 6:00 PM on 18 December and 8:00 PM the same day may not have been seen.

## What you should do

1. **Sign in with the new temporary password** IT gave you, and choose a new password you haven't used anywhere else.
2. **Check the RSS Feeds folder** for any invoice or payment emails and handle them as normal.
3. **Before changing any bank details or paying a new account**, call the supplier on a phone number you already have. Never use a number from the email itself.
4. **Re-register your phone for MFA** with IT on a call, so we can confirm it's you.
5. If you receive an unexpected "please sign in" link or code, **don't enter your details**. Forward it to us.

## What Verenox has done

- Signed your account out everywhere and reset your password (8:02–8:03 PM).
- Removed the attacker's phone from your account (8:04 PM).
- Deleted the hidden email rule (8:05 PM).
- Removed the app's access (9:13 PM).
- We are extending the extra sign-in check to every account. We are also adding alerts for hidden email rules and for new phones being added to accounts.

## Who to contact

Verenox Security Operations, security@verenox.example. Please quote **VRX-0102**.
