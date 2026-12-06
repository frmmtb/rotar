.PHONY: demo down logs health rotate incidents

demo:
	@if [ ! -f demo/app/.env ]; then cp demo/app/.env.example demo/app/.env; echo "Creado demo/app/.env"; fi
	docker compose -f demo/docker-compose.yml up -d --build
	@echo "Esperando a que la app responda..."
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		if curl -sf http://localhost:8000/health >/dev/null 2>&1; then \
			echo "OK: $$(curl -s http://localhost:8000/health)"; \
			exit 0; \
		fi; \
		sleep 2; \
	done; \
	echo "La app no respondió a tiempo. Ver logs: make logs"; exit 1

down:
	docker compose -f demo/docker-compose.yml down

logs:
	docker compose -f demo/docker-compose.yml logs --tail=80

health:
	curl -s http://localhost:8000/health
