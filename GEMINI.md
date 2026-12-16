# Proyecto: Sistema de Gestión de Calidad Hospitalario (SGCH - RRHH)
- **Servidor:** HP t740 (Linux x86_64) con Docker y PostgreSQL 17.4.
- **Estructura del Taller (`~/docker-stacks/sgch-rrhh`):**
  - `./portal`: Código fuente de `portal-sgc-rrhh`.
  - `./evaluaciones`: Código fuente de `evaluaciones_desempeno` (`node:20-alpine`).
  - `./privilegios`: Código fuente de `sistema_privilegios` (`node:20-alpine`).

## Fronteras de Seguridad Críticas (PROHIBIDO)
1. **Prohibición absoluta sobre `/DATA/AppData`:** Nunca leas, listes ni modifiques nada en `/DATA/AppData` (contiene `app-clinica` con datos de pacientes, `Respaldos_Hospital` y las bases de datos en producción).
2. **Contenedores intocables:** Nunca detengas ni modifiques los contenedores en producción (`postgresql`, `respaldo-hospital-local`, `backend-evaluaciones`, `backend-privilegios`, `waha-clinica`).
3. **Entorno de Pruebas (`dev`):** Para pruebas de desarrollo, levanta una instancia aislada de `postgres:17-alpine` usando el volumen `./data-dev` y datos ficticios (seeds), en puertos libres (evitando 5432, 5433, 4000, 3000-3020, 8080-8501).
4. **Control humano:** Muestra siempre los cambios propuestos y pide confirmación antes de levantar contenedores.
