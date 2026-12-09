# Microsoft Entra ID sign-in

Comporta can sign in to Azure databases with a **Microsoft Entra ID service principal** instead of a user name and password in the connection string. Comporta asks Entra for a short-lived access token and the database accepts the token as the credential.

Contents: [When to use it](#when-to-use-it) · [What is supported](#what-is-supported) · [Step 1: register the app](#step-1-register-the-app-in-entra-id) · [Step 2: prepare the database](#step-2-prepare-the-database-and-fill-in-comporta) · [Scopes](#token-scopes) · [Troubleshooting](#troubleshooting) · [Sovereign clouds](#sovereign-and-private-clouds) · [Security](#security-notes) · [Trying it on Azure](#trying-it-on-a-real-azure-for-little-money)

## When to use it

Use it when:

- your Azure database only accepts Entra ID sign-in (password authentication is turned off);
- your company policy bans long-lived database passwords;
- you want the database to know *which app* connected, and to revoke it in one place.

If a plain user and password work for you, keep them. Nothing changes for existing connections.

## What is supported

| | Supported |
|---|---|
| Identity | A **service principal** (an app registration) |
| Credential | **Client secret**, or **certificate** as a PEM (certificate plus its RSA private key, not encrypted) |
| Where Comporta runs | Anywhere, in particular outside Azure, in Docker |
| Managed identity, device code, `az login` | Not yet |
| Databases | Azure SQL / SQL Server, Azure Database for PostgreSQL Flexible Server, Azure Database for MySQL Flexible Server, Redis (Azure Cache for Redis and Azure Managed Redis) |

Other database types do not show the Entra ID option.

## Step 1: register the app in Entra ID

You do this once, in the [Microsoft Entra admin center](https://entra.microsoft.com) (or the Azure portal, **Microsoft Entra ID**).

1. Go to **App registrations**, then **New registration**. Give it a name (for example `comporta`). This name matters later: PostgreSQL and MySQL use it as the database user. Pick **Accounts in this organizational directory only**.
2. On the **Overview** page, copy two values:

   | Entra ID calls it | Comporta field |
   |---|---|
   | Application (client) ID | **Client ID** |
   | Directory (tenant) ID | **Tenant ID** |

   The Tenant ID can also be the tenant domain, such as `contoso.onmicrosoft.com`.
3. Create the credential. Choose one.

   **Client secret.** Go to **Certificates & secrets**, **New client secret**. Copy the **Value** right away: Entra shows it only once. Do not copy the *Secret ID*. Secrets expire, so note the date.

   **Certificate.** Make a key and a certificate, upload the certificate, and give Comporta one PEM with both:

   ```bash
   # key and self-signed certificate, valid for one year
   openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
     -subj "/CN=comporta" -keyout comporta-key.pem -out comporta-cert.pem

   # the file you paste or load into Comporta: certificate + private key
   cat comporta-cert.pem comporta-key.pem > comporta-entra.pem
   ```

   In **Certificates & secrets**, **Certificates**, **Upload certificate**, send `comporta-cert.pem` (the public part only). Then delete `comporta-key.pem` and keep `comporta-entra.pem` somewhere safe.

   Comporta needs an **RSA** key **without a passphrase**. `-nodes` makes it so. An encrypted key (`BEGIN ENCRYPTED PRIVATE KEY`), an EC key, or a key that does not match the first certificate in the file is refused.

You do not need to give the app any API permission or Azure role for this: the database grants the access (step 2).

## Step 2: prepare the database and fill in Comporta

In Comporta, open **New connection**, choose the type, and set the sign-in to **Microsoft Entra ID (service principal)**. Fill in:

| Field | What to type |
|---|---|
| **Tenant ID** | The Directory (tenant) ID, a GUID, or the tenant domain |
| **Client ID** | The Application (client) ID, a GUID |
| **Credential** | **Client secret** or **Certificate** |
| **Client secret** / **Certificate and private key (PEM)** | The secret's Value, or the PEM. The form can load a `.pem` file; it is read in your browser |
| User field | Depends on the database, see below |

The connection string has **no user and no password**: the token is the password. Comporta turns TLS on if you leave it out, and refuses a setting that turns it off.

The steps below run on the Azure side, with the Entra admin account, not in Comporta.

### Azure SQL Database / SQL Server

On Azure:

1. Set a **Microsoft Entra admin** on the logical server (**Settings, Microsoft Entra ID**).
2. The server needs an identity that may read the directory, so it can look up the app. Give the server's managed identity the **Directory Readers** role, or the Graph application permission `Application.Read.All`. Without it, `CREATE USER ... FROM EXTERNAL PROVIDER` fails.
3. Connected to the **user database** as the Entra admin, create the user and grant only what you need:

   ```sql
   CREATE USER [comporta] FROM EXTERNAL PROVIDER;   -- the app registration's display name
   ALTER ROLE db_datareader ADD MEMBER [comporta];
   -- add db_datawriter, db_ddladmin ... only if you will turn those permissions on
   ```

In Comporta:

| Field | Value |
|---|---|
| Connection string | `sqlserver://myserver.database.windows.net?database=dbname&encrypt=true` |
| User | none: SQL Server reads who the app is from the token |

`encrypt=disable` or `encrypt=false` is refused, and so is `TrustServerCertificate=true` (in any spelling the driver takes), which skips checking the server's certificate, and a `hostnameincertificate` other than the server's own name. Leaving `encrypt` out is fine: Comporta sets `encrypt=true`. A `user id` or `password` in the string is refused.

### Azure Database for PostgreSQL Flexible Server

On Azure:

1. In the server's **Authentication** page, turn on **Microsoft Entra authentication** (or *PostgreSQL and Microsoft Entra authentication*) and add an Entra admin.
2. Connected to the `postgres` database as the Entra admin, create the role for the app. The first argument is the app's **display name**:

   ```sql
   SELECT * FROM pgaadauth_create_principal('comporta', false, false);
   -- the two flags: isAdmin = false, isMfa = false
   GRANT CONNECT ON DATABASE dbname TO "comporta";
   GRANT USAGE ON SCHEMA public TO "comporta";
   GRANT SELECT ON ALL TABLES IN SCHEMA public TO "comporta";
   ```

In Comporta:

| Field | Value |
|---|---|
| Connection string | `postgres://myserver.postgres.database.azure.com:5432/dbname?sslmode=verify-full` |
| **Database role** | the name given to `pgaadauth_create_principal`, here `comporta` |

Only `sslmode=verify-full` is accepted: it checks the server's certificate and that it was issued for the host name. `disable`, `allow`, `prefer`, `require` and `verify-ca` are refused. Left out, Comporta uses `verify-full`. Azure's certificates chain to public roots, which the Comporta image trusts; for a server with a private CA see [the certificate check](#the-servers-certificate-must-be-verified).

### Azure Database for MySQL Flexible Server

On Azure:

1. Set a **Microsoft Entra admin** on the server (**Authentication** page). You need Entra authentication enabled; you can allow both MySQL and Entra, or Entra only.
2. Connected as the Entra admin, create the user and grant access:

   ```sql
   CREATE AADUSER 'comporta' IDENTIFIED BY 'CLIENT_ID_OF_THE_APP';
   GRANT SELECT ON dbname.* TO 'comporta'@'%';
   ```

   The `IDENTIFIED BY` value is the **Application (client) ID** of the app. Check the current syntax in the [Microsoft guide](https://learn.microsoft.com/azure/mysql/flexible-server/how-to-azure-ad).

In Comporta:

| Field | Value |
|---|---|
| Connection string | `mysql://myserver.mysql.database.azure.com:3306/dbname?tls=true` |
| **Database user** | the name given to `CREATE AADUSER`, here `comporta` |

Azure takes the token as a clear-text password. Comporta does this on its own (it turns on the MySQL clear-text plugin, and only with TLS). You do not set `allowCleartextPasswords`. `tls=false`, `tls=preferred` and `tls=skip-verify` are refused; left out, Comporta uses `tls=true`, which verifies the server's certificate.

### Redis: Azure Cache for Redis and Azure Managed Redis

On Azure:

1. In the cache, turn on **Microsoft Entra Authentication**. (Look for it under **Authentication** in the cache's settings.)
2. Add an **access policy assignment** for the service principal. Use a built-in policy such as **Data Reader** for read-only, or **Data Contributor** to allow writes.
3. Find the app's **Object ID**: **Enterprise applications**, open the app, copy **Object ID**. This is **not** the Application (client) ID of the app registration. They are different numbers, and mixing them up is the most common mistake here.

In Comporta:

| Field | Value |
|---|---|
| Connection string | Azure Cache for Redis: `rediss://mycache.redis.cache.windows.net:6380/0`. Azure Managed Redis: `rediss://<host name shown in the portal>:10000/0` |
| **Object ID of the service principal** | the GUID from Enterprise applications |

Redis on Azure only talks TLS, so the string must start with `rediss://` (two s). A plain `redis://` is refused, and so is `skip_verify=true`. The Azure Cache for Redis port is `6380`; Azure Managed Redis uses `10000`.

The token lives for a limited time and Redis drops a connection whose token expires. Comporta sends a new `AUTH` with a fresh token about 4 minutes before the old one ends, so open connections keep working. You do nothing.

Azure Cache for Redis is being retired (2028 for Basic, Standard and Premium; 2027 for the Enterprise tiers), so for new work prefer Azure Managed Redis. Confirm the dates on Microsoft's pages.

## Token scopes

Comporta asks Entra for one scope per database type. You do not set it; it is here so you can read the logs and Entra's sign-in log.

| Database | Scope | Who receives the token |
|---|---|---|
| Azure SQL / SQL Server | `https://database.windows.net/.default` | sent as the access token in the TDS login |
| PostgreSQL Flexible | `https://ossrdbms-aad.database.windows.net/.default` | sent as the password, user = the role |
| MySQL Flexible | `https://ossrdbms-aad.database.windows.net/.default` | sent as the password, in clear text over TLS, user = the AADUSER |
| Redis (both) | `https://redis.azure.com/.default` | `AUTH <Object ID> <token>` |

Tokens last between 5 and 60 minutes. For PostgreSQL, MySQL and SQL Server, Azure checks the token only when a connection is opened, and Comporta gets a fresh one for each new connection. For Redis, see above.

## Troubleshooting

Use **Test** in the connection form first. Its message tells you which side failed.

### Comporta's own checks

These appear next to the field, before anything reaches Azure.

| Message (shortened) | Meaning and fix |
|---|---|
| does not support Microsoft Entra ID sign-in | The type is not one of the four above. |
| Enter the tenant ID (a GUID) or the tenant domain | Tenant ID is neither a GUID nor a domain like `contoso.onmicrosoft.com`. |
| Enter the application (client) ID: a GUID | Client ID must be a GUID. |
| Choose how the app authenticates | Pick **Client secret** or **Certificate**. |
| Enter the client secret, or the certificate PEM | The secret is empty. On edit you may leave it blank to keep the saved one, but only if the saved credential is the same kind and the connection still goes to the same server (same type, host and port). If you switch between secret and certificate, or point the connection string at another server, type it again: Comporta never sends the saved one's tokens to a server it was not saved for. |
| The certificate must be a PEM with the certificate and its unencrypted RSA private key | Not a valid PEM, key encrypted, key not RSA, or the key does not match the certificate. Rebuild it as in [step 1](#step-1-register-the-app-in-entra-id). |
| Enter the database user created for the service principal | PostgreSQL and MySQL need the role or user. |
| On Redis the user is the Object ID of the service principal: a GUID | You typed something that is not a GUID. Use the Object ID from Enterprise applications. |
| leave the user and password out of the connection string | Remove `user:pass@` (or `user id=`, `password=`). The token is the password. |
| Entra ID needs TLS with the server's certificate verified | The string turns TLS off, or skips the certificate check. Use `sslmode=verify-full`, `tls=true`, `encrypt=true` without `TrustServerCertificate`, or `rediss://` without `skip_verify`. See [below](#the-servers-certificate-must-be-verified). |

### Errors from Entra ID

They start with `Entra ID: could not get a token:` followed by the `AADSTS` code.

| Code | Meaning | What to do |
|---|---|---|
| `AADSTS7000215` | Invalid client secret | You copied the Secret ID instead of the Value, the secret expired, or it has a typo. Make a new secret and copy its **Value**. |
| `AADSTS700016` | Application not found in the tenant | The Client ID is wrong, or belongs to another tenant. Check Tenant ID and Client ID on the app's Overview page. |
| `AADSTS90002` | Tenant not found | The Tenant ID or domain is misspelled, or you are using a sovereign cloud ([see below](#sovereign-and-private-clouds)). |

Any other `AADSTS` code: search it in Microsoft's [error code list](https://learn.microsoft.com/entra/identity-platform/reference-error-codes).

### Errors from the database

| Database | Message | Usual cause |
|---|---|---|
| SQL Server | `Login failed for user '<token-identified principal>'` | The token was good, but the app has no user in this database. Run `CREATE USER [app] FROM EXTERNAL PROVIDER` in the **user database** (not `master`), with the exact display name. |
| SQL Server | `Failed to authenticate the user ... in Active Directory` | The server could not look the app up: give it Directory Readers / `Application.Read.All`. |
| PostgreSQL | `password authentication failed for user "x"` | The role does not exist, the name differs from the one in Comporta (it is case-sensitive), Entra authentication is off on the server, or the token's tenant is not the one the server trusts. |
| MySQL | `Access denied for user` | The AADUSER does not exist or the name differs; or the Entra admin is not set. |
| Redis | `WRONGPASS` or `invalid username-password pair` | You used the Application ID instead of the Object ID, or no access policy is assigned. |
| any | TLS or certificate errors | Use the full server name (`...database.windows.net`), not an IP, so the name matches the server certificate. A firewall rule must also allow Comporta's IP. |
| any | `i/o timeout`, `no such host` | Network: the Azure firewall, a private endpoint, or DNS. Not an Entra problem. |

If the AADSTS error is gone but the database still refuses, the token was fine and the problem is on the database side.

### SQL Server outside Azure: `Login failed for user ''`

A SQL Server that is not Azure SQL (in a container, a VM or on premises) does not take Entra ID tokens unless it is Azure Arc-enabled SQL Server 2022 or later with Entra authentication set up. Otherwise the login fails with an empty user name:

```
Login failed for user ''.
```

and the server's error log says why:

```
Login failed for user ''. Reason: Server is configured for Integrated authentication only.
```

The token never got checked: the server does not know Entra ID. Use Azure SQL Database or Azure SQL Managed Instance, or sign in with a password in the connection string.

### The server's certificate must be verified

With Entra ID the access token goes to the database as the password, and it is valid on every server of that type for up to an hour. So Comporta accepts TLS only when the server's certificate is checked: `sslmode=verify-full` on PostgreSQL, `tls=true` on MySQL, `encrypt=true` (or `strict`) without `TrustServerCertificate=true` or another `hostnameincertificate` on SQL Server, and `rediss://` without `skip_verify` on Redis. There is no switch to turn this off.

Azure's servers present certificates from public CAs, which the Comporta image already trusts: nothing to do. A server with a certificate from a private CA (a test bed, a proxy, an internal PKI) needs that CA trusted:

- **PostgreSQL:** add `sslrootcert=/path/to/ca.crt` to the connection string, with the file mounted in the container (`sslmode=verify-full&sslrootcert=/certs/ca.crt`).
- **MySQL, SQL Server and Redis:** set `SSL_CERT_FILE=/path/to/ca-bundle.crt` in the container's environment, and mount the file. Go reads it **instead of** the system roots, so make it a bundle with your CA and the public roots (for example the image's `/etc/ssl/certs/ca-certificates.crt` with your CA appended) if Comporta also reaches Azure or other servers.

Use the server's name, not its IP, in the connection string, so the name matches the certificate.

## Sovereign and private clouds

Comporta uses the Azure public cloud (`login.microsoftonline.com`). For Azure US Government, Azure China (21Vianet) or another cloud, set the authority host in the container's environment, as the Azure SDK does:

```
AZURE_AUTHORITY_HOST=https://login.microsoftonline.us
```

Common values: `https://login.microsoftonline.com` (public), `https://login.microsoftonline.us` (US Government), `https://login.chinacloudapi.cn` (China). The authority must be `https`.

When the authority is not Microsoft's public one, the SDK asks `login.microsoftonline.com` about it first ("instance discovery"). For a private cloud that cannot reach that address, turn it off:

```
COMPORTA_ENTRA_DISABLE_INSTANCE_DISCOVERY=true
```

The value must be exactly `true`. Leave it unset otherwise.

Note that the token scopes and the database host names in the table above are the public cloud's. Sovereign clouds use other domains (for example `database.usgovcloudapi.net`); this is not tested by Comporta, so try with **Test** first.

## Security notes

- The client secret or the PEM is **encrypted at rest** with the same key and cipher as the connection strings (`COMPORTA_SECRET_KEY`, AES-256-GCM). Changing the key re-encrypts both together.
- The API **never returns** it. The form only learns that one is saved (**Saved: leave blank to keep it.**).
- The **audit log** of admin changes shows `entra.secret: replaced` or `removed`, never the value. Changes of tenant, client ID, credential kind and user name are listed with their old and new values.
- Tokens stay in memory. They are not written to disk or the audit log.
- A saved secret **stays with its server**. Changing the connection's type, host or port (or adding a fallback host) needs the secret typed again, on save and on **Test**: an access token works on every server of its kind, so Comporta never fetches one for a server the secret was not saved for. A **Test** that signs in with the saved secret is written to the audit log as `connection.test_saved_entra_secret`, with where it went and the result, never the secret.
- Give the database user **only the grants it needs**. Comporta's permissions are the gateway; the database user is the last line of defense. Create the app's user with read-only roles, and add write roles only if you turn those permissions on.
- Prefer a **certificate** over a secret when you can: a secret is a password that travels in more places. Either way, rotate before the expiry date: edit the connection and type the new value.
- Use one app registration per Comporta installation, so you can revoke one without touching the others.

## Trying it on a real Azure for little money

The automated tests use a local imitation of Entra ID, so a run against the real Azure is up to you. Prices and offers change; confirm them on Azure's pages before you start, and set a **budget alert** in Cost Management.

- **Free account.** New accounts get about US$200 of credit for 30 days and a set of free monthly amounts. It needs a credit or debit card that is not prepaid.
- **Azure SQL Database free offer.** One free serverless database per subscription, with 100,000 vCore-seconds per month. It is enough for this test. Choose to *pause* it when the allowance ends, so it does not bill.
- **PostgreSQL and MySQL Flexible Server.** The `Standard_B1ms` size (Burstable) is free for 12 months on a new free account, with a limit of hours and storage per month.
- **Azure Managed Redis.** The `Balanced B0` size costs about US$0.016 per hour (roughly US$12 a month if left on). Create it, test, and delete it the same day.
- Put everything in **one resource group**, so that one delete at the end removes it all.

A cheap order: SQL (free offer), then PostgreSQL, then MySQL, then Redis for an hour or two.

## References

- Azure SQL: [Microsoft Entra service principals](https://learn.microsoft.com/azure/azure-sql/database/authentication-aad-service-principal)
- PostgreSQL: [Use Microsoft Entra ID for authentication](https://learn.microsoft.com/azure/postgresql/flexible-server/security-entra-configure)
- MySQL: [Use Microsoft Entra ID for authentication](https://learn.microsoft.com/azure/mysql/flexible-server/how-to-azure-ad)
- Azure Managed Redis: [Use Microsoft Entra ID for cache authentication](https://learn.microsoft.com/azure/redis/entra-for-authentication)
- Azure Cache for Redis: [Use Microsoft Entra ID for cache authentication](https://learn.microsoft.com/azure/azure-cache-for-redis/cache-azure-active-directory-for-authentication)
