# Controlador inicial da Fábrica Lume

## Estado
Controlador local-first de estado e evidências. Ele não executa código do projeto, agentes, comandos Gradle ou scripts fornecidos por manifestos. Isso é intencional: o executor/sandbox será uma etapa separada.

## Requisitos
Python 3.10+; somente biblioteca padrão.

## Uso

```bash
python3 factory/scripts/factory_controller.py --root factory/state init factory/projects/lume2-launcher.json
python3 factory/scripts/factory_controller.py --root factory/state status lume2-launcher
python3 factory/scripts/factory_controller.py --root factory/state transition lume2-launcher static-checks READY --note "preflight concluído"
python3 -m unittest discover -s factory/tests -v
```

Para marcar uma tarefa como PASSED, registre antes um relatório de teste/build:

```bash
python3 factory/scripts/factory_controller.py --root factory/state evidence lume2-launcher static-checks test_report /caminho/relatorio.txt
python3 factory/scripts/factory_controller.py --root factory/state transition lume2-launcher static-checks PASSED --note "relatório verificado"
```

## Segurança e limitações
- O controlador valida manifestos e transições; não executa comandos arbitrários.
- Cada projeto tem um arquivo de estado separado.
- Evidências são registradas com SHA-256, nome e tamanho; o arquivo original deve ser armazenado fora do estado e preservado pelo executor.
- O estado local não é um banco distribuído nem um sistema de locks para múltiplos workers.
- Não usar como substituto de sandbox, revisão humana, proteção de branches ou CI.
- O projeto exemplo é apenas manifesto; não representa resultado de build.

## Gerar um aplicativo Android independente

O template inicial cria um app Kotlin nativo mínimo, sem dependências de runtime externas. Para gerar:

```bash
python3 factory/scripts/generate_android_project.py --manifest factory/projects/lume2-launcher.json --output /tmp/lume-factory-output
cd /tmp/lume-factory-output/lume2-launcher
gradle wrapper --gradle-version 8.13
./gradlew :app:assembleDebug
```

O gerador nunca sobrescreve um destino existente e não executa Gradle. O projeto gerado é um esqueleto inicial, não um produto pronto para publicação. O SDK Android 36 e JDK 17 precisam estar disponíveis para o build. A compatibilidade da combinação Gradle/AGP/Kotlin deve ser confirmada por build real no runner; até lá, considere o template como piloto.
