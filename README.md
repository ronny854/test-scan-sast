# test-scan-sast

Aplicación JavaScript **vulnerable a propósito** para comparar GitHub Advanced Security (GHAS) con herramientas open source. No desplegar. Los secretos son falsos, generados al azar.

## Workflows

| Workflow | Herramientas | Dónde ver los resultados |
| --- | --- | --- |
| `opensource.yml` | Sonar, Trivy, Gitleaks | Artefacto `consolidated-report` (`.md`) y resumen de la ejecución |
| `ghas.yml` | CodeQL, Dependency Review | Security > Code scanning; el pull request |

Dependabot y secret scanning también son parte de GHAS, pero se activan en la configuración del repositorio, no en un workflow.

| Categoría | GHAS | Open source |
| --- | --- | --- |
| Código (SAST) | CodeQL | Sonar |
| Dependencias | Dependabot, Dependency Review | Trivy |
| Secretos | Secret scanning | Gitleaks, Trivy |

## Configuración necesaria

1. Secreto `SONAR_TOKEN` en Settings > Secrets and variables > Actions.
2. Comprobar `sonar.organization` y `sonar.projectKey` en `sonar-project.properties`.
3. Desactivar *Automatic Analysis* en SonarQube Cloud (Administration > Analysis Method).
4. En Settings > Advanced Security: activar Dependency graph, Dependabot alerts y Secret scanning, y no usar el *default setup* de CodeQL.

## Vulnerabilidades incluidas

| Vulnerabilidad | CWE | Archivo |
| --- | --- | --- |
| Inyección SQL | 89 | `src/routes/users.js` |
| Detalles internos en errores | 209 | `src/routes/users.js` |
| XSS reflejado | 79 | `src/routes/users.js` |
| Hash MD5 para contraseñas | 327, 916 | `src/routes/users.js` |
| Cookie sin `httpOnly` ni `secure` | 614, 1004 | `src/routes/users.js` |
| Aleatoriedad insegura | 338 | `src/routes/users.js` |
| Path traversal | 22 | `src/routes/files.js` |
| Redirección abierta | 601 | `src/routes/files.js` |
| Inyección de comandos | 78 | `src/routes/tools.js` |
| Inyección de código (`eval`) | 94 | `src/routes/tools.js` |
| SSRF | 918 | `src/routes/tools.js` |
| Deserialización insegura | 502 | `src/routes/tools.js` |
| Prototype pollution | 1321 | `src/routes/tools.js` |
| ReDoS | 1333 | `src/routes/tools.js` |
| Secretos en el código | 798 | `src/config.js`, `certs/server.key` |
| Dependencias vulnerables | 1395 | `package.json` |
