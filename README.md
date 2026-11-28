# FoodTrack Pro 4.0

Aplicación Node.js + Express + PostgreSQL para catálogo de restaurantes, pedidos, repartidores, administración, alertas Web Push y PWA.

- Instrucciones para despliegue seguro: `LEEME_RENDER.txt`.
- Configuración y prueba de alertas: `LEEME_WEB_PUSH.txt`.
- No aplicar un Blueprint de Render encima de una instalación existente sin revisar sus recursos y variables.
- Mantener los valores existentes de `DATABASE_URL` y `JWT_SECRET`; no subir secretos a GitHub.

La actualización incluye migraciones aditivas al iniciar el servidor. Hacer una copia de seguridad de PostgreSQL antes de desplegar.


## v4.1 – Alertas, fotografías, activación y QR

- Alertas sonoras repetidas y control de intensidad en el panel del dueño (cuando la app está abierta y el navegador permite audio).
- Fotos de platos redimensionadas y comprimidas en el navegador; se presentan completas sin recorte.
- Fechas inclusivas de activación para cuentas de dueño y repartidor, validadas tanto en login como en cada solicitud autenticada.
- QR general de acceso/instalación PWA y QR individual por negocio.
- Migración aditiva de `activation_start` y `activation_end`; no elimina datos existentes.
- Dependencia nueva: `qrcode`. Render la instala al ejecutar `npm install`.
