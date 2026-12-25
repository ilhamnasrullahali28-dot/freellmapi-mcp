# freellmapi-mcp

Remote **Model Context Protocol (MCP)** server ringan (zero-dependency Node.js) untuk menghubungkan klien AI ke layanan **FreeLLMAPI**, dilengkapi dengan autentikasi **OAuth 2.0 + PKCE**, Dynamic Client Registration, dan Token Revocation.

## Pengaturan Environment Variables
Atur variabel berikut di dashboard **blitz.cloud** atau file `.env`:

| Variabel | Wajib | Keterangan |
| :--- | :---: | :--- |
| `FREELLMAPI_KEY` | Ya | API Key dari FreeLLMAPI. |
| `APP_URL` | Ya | URL publik aplikasi Anda (contoh: `https://app.prod.page`). |
| `OAUTH_PASSWORD` | Tidak | Password login saat menghubungkan OAuth (default: nilai `FREELLMAPI_KEY`). |
| `OAUTH_SECRET` | Tidak | Kunci rahasia penanda tangan token HMAC. |
| `FREELLMAPI_BASE_URL` | Tidak | Default: `https://freellmapi.com/v1`. |

## Menjalankan Server
```bash
npm start
```

## Endpoint MCP
```text
https://nama-app-anda.prod.page/mcp
```
