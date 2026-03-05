#!/bin/bash
set -e

# Start Ollama server in the background
ollama serve &
OLLAMA_PID=$!

# Wait for the server to become ready
echo "Waiting for Ollama server to start..."
for i in $(seq 1 60); do
    if curl -sf http://localhost:11434/api/tags > /dev/null 2>&1; then
        echo "Ollama server is ready."
        break
    fi
    if [ "$i" -eq 60 ]; then
        echo "ERROR: Ollama server failed to start within 60 seconds."
        exit 1
    fi
    sleep 1
done

# Pull configured models if not already present
MODELS="${OLLAMA_MODELS:-qwen2.5-coder:14b qwen2.5-coder:7b}"
for model in $MODELS; do
    if ollama list | grep -q "^${model}"; then
        echo "Model ${model} already present, skipping pull."
    else
        echo "Pulling model ${model}..."
        ollama pull "${model}"
    fi
done

echo "All models ready. Ollama is serving on :11434"

# Foreground the server process
wait $OLLAMA_PID
