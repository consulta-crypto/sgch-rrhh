# Respaldo y restauración de `hu_rrhh_sgc`

Los respaldos de producción contienen datos reales de personal. Guárdalos fuera del repositorio y del entorno de
desarrollo, con permisos solo para el operador.

## Ensayo (obligatorio antes de migrar)

En una hora sin usuarios:

```bash
ORIGEN=postgresql USUARIO=casaos ./ops/ensayo_restauracion.sh
```

El script respalda, restaura en un PostgreSQL desechable sin red y compara el número de filas de cada tabla.

| Resultado | Significado |
|---|---|
| `OK` (código 0) | El respaldo se puede restaurar y los conteos coinciden. |
| `AVISO` (código 2) | Hubo escrituras durante el respaldo. Repetir. |
| `FALLO` u otro error | El respaldo **no** sirve todavía. No migrar. |

Revisa `roles.log`: el aviso de un rol que ya existe es normal; otros errores no.

El ensayo compara conteos, no el contenido de cada fila, y los roles se guardan **sin contraseñas**: tenlas
registradas aparte, o habrá que asignarlas de nuevo tras una pérdida del servidor.

## Restauración real

Solo ante una pérdida o una migración fallida. Sustituye `<carpeta>` por la del respaldo elegido.

1. Comprobar la integridad: `cd <carpeta> && sha256sum -c SHA256SUMS`.
2. Detener `backend-evaluaciones` (y cualquier otra aplicación que escriba en la base).
3. Restaurar en una base **nueva**, sin borrar la actual:

   ```bash
   docker exec postgresql createdb -U casaos hu_rrhh_sgc_restaurada
   docker exec -i postgresql pg_restore -U casaos -d hu_rrhh_sgc_restaurada --exit-on-error < <carpeta>/hu_rrhh_sgc.dump
   ```

   En un servidor nuevo, cargar antes `roles.sql` y asignar las contraseñas.
4. Revisar conteos contra `<carpeta>/conteos_antes.txt`.
5. Intercambiar nombres (sin conexiones abiertas), conservando la base dañada:

   ```bash
   docker exec postgresql psql -U casaos -d postgres -v ON_ERROR_STOP=1 \
     -c 'ALTER DATABASE hu_rrhh_sgc RENAME TO hu_rrhh_sgc_anterior' \
     -c 'ALTER DATABASE hu_rrhh_sgc_restaurada RENAME TO hu_rrhh_sgc'
   ```

6. Los permisos a nivel de base (`GRANT CONNECT`, `ALTER ROLE ... IN DATABASE`) no viajan en el respaldo:
   volver a aplicarlos.
7. Iniciar la aplicación y probar el inicio de sesión y la consulta de un expediente.
