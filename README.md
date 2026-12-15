
## Acceso con usuario y contraseña

La web se sirve con `node server.js` y pide iniciar sesión. Los usuarios **no** están en el código:
se configuran en Render, en la variable de entorno `USERS`, con este formato:

    Usuario 1:contraseña1;Usuario 2:contraseña2

`SESSION_SECRET` debe ser un texto aleatorio largo. Si se cambia, se cierran todas las sesiones.
