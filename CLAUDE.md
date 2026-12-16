# Proyecto: SGCH - RRHH (Sistema de Gestión de Calidad Hospitalario)

Servidor HP t740 (Linux x86_64) con Docker y PostgreSQL 17.4. Directorio de trabajo: `~/docker-stacks/sgch-rrhh`.

## Estructura
- `./portal`: `portal-sgc-rrhh`
- `./evaluaciones`: `evaluaciones_desempeno` (`node:20-alpine`)
- `./privilegios`: `sistema_privilegios` (`node:20-alpine`)
- `./data-dev`: volumen de la base de datos de desarrollo (datos ficticios)
- `docker-compose.dev.yml`: stack de desarrollo

## Entorno de desarrollo aislado
- Red: `sgch-rrhh_sgch-dev-net` (`sgch-dev-net` en el compose).
- Puertos permitidos en el host:
  - 4100 → `sgch-portal-dev`
  - 4101 → `sgch-evaluaciones-dev`
  - 4102 → `sgch-privilegios-dev`
  - 5434 → `sgch-db-dev` (`postgres:17-alpine`, volumen `./data-dev`)
- Solo datos ficticios (seeds). Nunca datos reales de pacientes o personal.

## Prohibiciones absolutas
1. **No leer, listar ni modificar `/DATA/AppData`** (contiene `app-clinica` con datos de pacientes, `Respaldos_Hospital` y las bases de datos de producción).
2. **No usar ni tocar el puerto 5432** (PostgreSQL de producción).
3. **No usar ni tocar el puerto 3100.**
4. **No detener, reiniciar ni modificar contenedores de producción:** `postgresql`, `respaldo-hospital-local`, `backend-evaluaciones`, `backend-privilegios`, `waha-clinica`.
5. No asignar puertos fuera de 4100-4102 y 5434 sin autorización expresa. Evitar siempre 5432, 5433, 4000, 3000-3020 y 8080-8501.

## Control humano
- **Antes de cualquier `docker compose` (up, down, restart, build, etc.)**: mostrar el comando y los cambios propuestos, y esperar confirmación explícita del usuario.
- Las consultas de solo lectura (`docker ps`, `docker network ls`, `docker logs`) no requieren confirmación, pero deben limitarse a los contenedores de `sgch-dev-net`.

## Aplicación técnica
Las prohibiciones de rutas y puertos también se aplican con reglas `deny` en `.claude/settings.json`. Son una barrera adicional, no sustituyen estas reglas.
