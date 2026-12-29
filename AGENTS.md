# AGENTS.md — safe-exec

Contexto breve y determinista para agentes que trabajen en este repositorio.

## Stack
- Tipo detectado por auditoría: non-web
- Ecosistemas: pip, docker, github-actions

## Comandos
- (sin package.json con scripts detectados)

## Reglas para agentes
- No reescribir historia ni hacer force-push.
- No tocar assets de audio, vídeo, letras, prompts ni composiciones.
- Cambios pequeños y verificables; ejecutar lint/test si existen.
- No commitear secretos ni ficheros `.env`.
