# alert-triage-bot

[English](README.md) | **Español**

[![CI](https://github.com/IanRebuffo/alert-triage-bot/actions/workflows/ci.yml/badge.svg)](https://github.com/IanRebuffo/alert-triage-bot/actions/workflows/ci.yml)

Triage automático de primer nivel para los findings de AWS GuardDuty. Cuando salta un finding, el bot lo enriquece con inteligencia de amenazas, decide qué tan grave es y qué hacer, y publica en Slack un resumen listo para actuar. El trabajo repetitivo que un analista haría con cada alerta (buscar la IP, ver quién hizo qué, evaluar la gravedad, avisar al equipo) pasa de minutos a segundos.

## Cómo funciona

```mermaid
flowchart LR
    GD[Finding de GuardDuty] --> EB[Regla de EventBridge<br/>severidad >= 4]
    EB --> L[Lambda: triage]
    SM[(Secrets Manager)] -. API keys .-> L
    L --> P[Parsear finding]
    P --> E[Enriquecer IP de origen<br/>AbuseIPDB]
    E --> A[Analista<br/>gravedad + acción]
    A --> S[Mensaje en Slack<br/>Desactivar key / Ignorar]
    L -- falla tras reintentos --> DLQ[(SQS DLQ)]
    L -. errores / mensajes en DLQ .-> CW[Alarmas de CloudWatch]
```

1. **Parsear.** El payload crudo de EventBridge se convierte en un modelo `Alert` chico, así el resto del código no depende del esquema de GuardDuty.
2. **Enriquecer.** La IP de origen se consulta en [AbuseIPDB](https://www.abuseipdb.com/) para obtener el puntaje de abuso, la cantidad de reportes, el ISP y si es un nodo de salida de Tor.
3. **Analizar.** Un `Analyst` convierte la alerta y la reputación en un `TriageVerdict` con:
   - la gravedad final;
   - una acción recomendada (`DISABLE_ACCESS_KEY`, `INVESTIGATE` o `IGNORE`);
   - un resumen y los motivos.
4. **Notificar.** El veredicto se publica en Slack como un mensaje de Block Kit con botones de acción.

Ejemplo con el finding de muestra incluido, contra la API real de AbuseIPDB:

```
--- AbuseIPDB ---
Puntaje:   100/100 -> MALICIOSA
Reportes:  311
Pais/ISP:  DE / Network for Tor-Exit traffic.
Tor:       si

--- Veredicto (rule-based) ---
Gravedad:  HIGH
Accion:    DISABLE_ACCESS_KEY
Resumen:   juan.perez ejecuto ListBuckets 3 veces desde 185.220.101.45 (DE, Tor), con puntaje de abuso 100/100 en AbuseIPDB.
```

GuardDuty lo calificó como MEDIUM. El bot lo subió a HIGH porque quien hizo la llamada es un nodo de salida de Tor conocido por actividad maliciosa, y recomienda desactivar la access key involucrada.

## Estructura del proyecto

```
triage/
  alert.py       evento de GuardDuty -> modelo Alert
  abuseipdb.py   cliente de reputación de IPs (timeouts, reintentos, manejo de errores)
  analyst.py     protocolo Analyst + implementación basada en reglas
  pipeline.py    parsear -> enriquecer -> analizar (compartido por CLI y Lambda)
  slack.py       mensaje Block Kit + envío por webhook
  handler.py     punto de entrada de AWS Lambda (secretos desde Secrets Manager)
  cli.py         corre el pipeline localmente
infra/           Terraform: EventBridge, Lambda, IAM, Secrets Manager, SQS DLQ, alarmas
scripts/         build_lambda.py arma el zip de despliegue
samples/         finding de GuardDuty de ejemplo (con el sobre de EventBridge)
tests/           tests con pytest; llamadas HTTP simuladas con `responses`
```

## Correrlo localmente

Requiere Python 3.12.

```bash
python -m venv .venv
.venv/Scripts/activate        # Windows; en macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env          # y completá tus claves
python -m triage.cli samples/guardduty_finding.json           # muestra el veredicto
python -m triage.cli samples/guardduty_finding.json --slack   # además lo publica en Slack

python -m pytest
```

| Variable | Para qué se usa |
|---|---|
| `ABUSEIPDB_API_KEY` | Enriquecimiento de IPs (plan gratis: 1.000 consultas/día). Opcional: sin ella, el triage corre sin datos de reputación. |
| `SLACK_WEBHOOK_URL` | [Incoming webhook](https://api.slack.com/messaging/webhooks) del canal de alertas. Solo hace falta con `--slack`. |
| `ANTHROPIC_API_KEY` | Reservada para el futuro analista con LLM. Todavía no se usa. |

## Desplegar en AWS

Requiere Terraform >= 1.6, credenciales de AWS y GuardDuty activado en la región.

```bash
python scripts/build_lambda.py          # -> build/lambda.zip (wheels para Linux x86_64)

cd infra
terraform init
terraform apply

# Guardar las claves en Secrets Manager. Nunca pasan por el código ni el estado de Terraform.
# Creá secrets.json fuera del repo:
# {"ABUSEIPDB_API_KEY": "...", "SLACK_WEBHOOK_URL": "https://hooks.slack.com/services/..."}
aws secretsmanager put-secret-value \
  --secret-id "$(terraform output -raw secret_arn)" \
  --secret-string file://../../secrets.json

# Disparar un finding de prueba de punta a punta
aws guardduty create-sample-findings \
  --detector-id "$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)" \
  --finding-types "UnauthorizedAccess:IAMUser/MaliciousIPCaller"
```

## Decisiones de diseño

**Analista intercambiable.** El paso de decisión está detrás de un protocolo `Analyst`. Hoy decide `RuleBasedAnalyst`: es determinista, gratis, testeable y fácil de auditar. Un analista con LLM puede implementar la misma interfaz y enchufarse sin tocar el pipeline, Slack ni Lambda. Las reglas quedan como respaldo si el modelo no está disponible.

**Degradación elegante.** El enriquecimiento es "best effort". Si AbuseIPDB está caído, se alcanzó el límite o falta la clave, el triage sigue sin reputación y las reglas recomiendan `INVESTIGATE`. Una caída del enriquecimiento nunca hace que se pierda una alerta.

**Política de reintentos según cada llamada.**
- Los `GET` a AbuseIPDB reintentan ante errores 5xx y de conexión, con backoff exponencial (0,5 s, 1 s, 2 s). No reintentan `429`, porque el cupo del plan gratis es diario.
- El `POST` a Slack no se reintenta en el código, porque podría duplicar el mensaje.
- En Lambda, un fallo de Slack se propaga a propósito: actúan los reintentos asíncronos de Lambda (2 intentos), y los eventos que siguen fallando terminan en una cola SQS de mensajes fallidos (DLQ), con una alarma de CloudWatch sobre su tamaño.

**Seguridad.**
- **Secretos.** `.env` (ignorado por git) en local y Secrets Manager en AWS. El valor del secreto se carga por fuera, así nunca aparece en el estado de Terraform. Los mensajes de error nunca incluyen la API key ni la URL del webhook, y hay tests que lo verifican.
- **Mínimo privilegio.** El rol de la Lambda solo puede escribir su propio log group, leer su propio secreto y enviar a su propia DLQ.
- **Datos no confiables.** Los campos de un finding pueden venir influenciados por un atacante (por ejemplo, el nombre de un usuario IAM). Por eso se escapan antes de entrar al formato mrkdwn de Slack, lo que evita menciones `<!channel>` y links inyectados.
- **Humano en el circuito.** La acción destructiva (desactivar una key) solo se sugiere, detrás de un diálogo de confirmación.

**Observabilidad.** Cada finding procesado genera una línea de log JSON estructurada (ID del finding, IP, puntaje de abuso, veredicto) que se puede consultar en CloudWatch Logs Insights. Hay alarmas ante errores de la Lambda y cuando la DLQ tiene mensajes.

## Próximos pasos

- **Conectar los botones de Slack.** Agregar un endpoint en API Gateway que verifique la firma de Slack y, al tocar "Desactivar access key", llame a `iam:UpdateAccessKey --status Inactive`. Encaja bien con Step Functions y un task token, para que el flujo espere la decisión humana.
- **Analista con LLM.** Agregar una implementación de `Analyst` que le pida a Claude un veredicto estructurado (JSON schema) y use las reglas como respaldo si falla.
- **Idempotencia.** EventBridge entrega "al menos una vez", así que hay que deduplicar por ID de finding con una escritura condicional en DynamoDB.
- **Contexto de CloudTrail.** Sumar al veredicto la actividad reciente del usuario en la API.
- **Más fuentes.** Sumar findings de Security Hub y un servidor MCP que exponga las mismas herramientas (`lookup_ip`, `get_user_activity`) a un asistente de IA.
