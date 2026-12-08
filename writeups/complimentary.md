---
difficulty: Easy
date: 2026-12-08
summary: A free app hands every guest the same Cognito guest credentials, and the unauth IAM role can scan the whole DynamoDB table — so you read every guest's record, not just your own.
tags: [cloud, aws, cognito, iam, dynamodb]
---

# Complimentary

Hacker Holidays, Day 03, at the Byte Lotus Hotel. The "Byte Lotus Wellness" app is free, asks for no account and shows no login screen, yet it already knows who you are the moment it opens. Something is quietly handing it cloud access behind the scenes — and whatever that something is, it isn't checking carefully. The objective: find the mechanism issuing credentials, use it to pull more than your own record, and read the flag out of another guest's data.

The room tags give the shape away: **Cognito** and **IAM misconfiguration**.

## Recon — a static site that bootstraps its own AWS access

The target is an S3 static website:

```
http://complimentary-wellness-app-332173347248.s3-website-us-east-1.amazonaws.com/
```

Two things fall out of that URL immediately: the region is **us-east-1**, and the bucket name carries the **AWS account id** (`332173347248`). More importantly, a static site has no backend — the whole app is client-side JavaScript. So everything the app needs to reach AWS without a login has to be shipped to the browser. That's where to look.

Reading the page's JS (grep the bundle for `cognito`, `identityPoolId`, `us-east-1:`, `dynamodb`, `TableName`) gives up the wiring:

| Thing | Value |
|-------|-------|
| Credential mechanism | Amazon **Cognito Identity Pool**, guest (unauthenticated) access enabled |
| Identity Pool ID | `us-east-1:836c0949-292d-485b-b532-52d5ca7bb688` |
| Data store | DynamoDB table `complimentary-GuestWellnessProfiles` |
| Region | us-east-1 |

That identity pool ID is the "something" handing out access. It isn't a secret — it's *meant* to be public, which is exactly the problem: a pool configured for unauthenticated identities will mint real AWS credentials for anyone who asks.

## Getting the behind-the-scenes credentials (Cognito unauth)

A Cognito Identity Pool can grant **guest** identities temporary AWS credentials with no sign-in at all. If that's switched on, the pool ID is all you need. Two calls:

```bash
export AWS_DEFAULT_REGION=us-east-1

# 1) get an identity in the pool — no authentication
IDENTITY_ID=$(aws cognito-identity get-id \
  --region us-east-1 \
  --identity-pool-id "us-east-1:836c0949-292d-485b-b532-52d5ca7bb688" \
  --query "IdentityId" \
  --output text)

# 2) exchange that identity for temporary STS credentials (the unauth role)
aws cognito-identity get-credentials-for-identity \
  --region us-east-1 \
  --identity-id "$IDENTITY_ID"
```

The second call returns an `AccessKeyId`, `SecretKey` and `SessionToken` — a real, if short-lived, set of AWS credentials, assigned to the identity pool's **unauthenticated IAM role**. Export them and you're acting as the app's guest role.

> **Finding #1 — Cognito identity pool allows unauthenticated access.** Anyone with the (public) pool ID can mint AWS credentials. Fix: disable guest access unless the app genuinely needs anonymous callers.

## "Ask it for more" — scan the whole DynamoDB table

The app only ever shows you *your* profile. But the record you see and the permission the credentials carry are two different things — and here the guest role's policy isn't scoped to your own item. It can read the entire table:

```bash
aws dynamodb scan --table-name "complimentary-GuestWellnessProfiles" --region us-east-1
```

That returns every guest's profile, each with `guest_id`, `name`, `email`, `phone`, `location`, `password` and `notes`. Your own record (the one the app was willing to show you) is in there — but so is everyone else's, which the app never intended to hand over.

The flag is planted in another guest's **`notes`** field, on a record whose own `password` value is a nudge that you're off the intended path. The note spells out the lesson directly:

```
"If you're reading this, the wellness app's guest role can read every
 profile, not just its own. THM{redacted}"
```

Flag:

```
THM{redacted}
```

> **Finding #2 — unauth IAM role scoped too broadly.** The guest role can `dynamodb:Scan` the full table instead of just the caller's own item. Fix below.

## The full path, in one line

Public S3 site ships its Cognito identity-pool ID in client JS → `get-id` on the pool needs no login → `get-credentials-for-identity` mints temporary creds on the unauthenticated IAM role → that role can `dynamodb:Scan` the whole `complimentary-GuestWellnessProfiles` table → read every guest's record → flag sits in another guest's `notes`.

No dead ends worth logging — it's a straight line once the pool ID and table name are out of the JavaScript.

## Remediation

- **Turn off unauthenticated access** on the Cognito identity pool unless anonymous use is a real requirement. "No login" is a product decision with a blast radius.
- **Scope the guest role to the caller's own data.** DynamoDB supports fine-grained access control: a policy condition on `dynamodb:LeadingKeys` tied to the Cognito identity (`${cognito-identity.amazonaws.com:sub}`) restricts an identity to rows keyed by its own ID, so `Scan`/`Query` can't reach other guests. Prefer `GetItem` on the caller's key over an open `Scan` in the first place.
- **Don't store data behind a guest-reachable role that guests shouldn't see.** Contacts, location and passwords for every guest sitting in one table that the anonymous role can read is the whole vulnerability, independent of the UI. Separate sensitive data, encrypt it, and keep it off the guest role's path.
- **Treat client-shipped identifiers as public.** Pool IDs, table names and bucket names in front-end code are not a security boundary — authorization on the role is.
