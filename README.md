[![Discord](https://img.shields.io/badge/chat-on%20discord-7289da.svg?sanitize=true)](https://discord.gg/GUAy9wErNu)
[![](https://img.shields.io/discord/908084610158714900)](https://discord.gg/GUAy9wErNu)
[![Static Badge](https://img.shields.io/badge/github-assemblyline-blue?logo=github)](https://github.com/CybercentreCanada/assemblyline)
[![Static Badge](https://img.shields.io/badge/github-assemblyline\_service\_pe-blue?logo=github)](https://github.com/CybercentreCanada/assemblyline-service-pe)
[![GitHub Issues or Pull Requests by label](https://img.shields.io/github/issues/CybercentreCanada/assemblyline/service-pe)](https://github.com/CybercentreCanada/assemblyline/issues?q=is:issue+is:open+label:service-pe)
[![License](https://img.shields.io/github/license/CybercentreCanada/assemblyline-service-pe)](./LICENSE)
# PE Service

This service extracts attributes (imports, exports, section names, ...) from windows PE files using the python library LIEF.

This is a replacement for the original PEFile service of AssemblyLine.

# Dependencies
This service uses the LIEF library.
It also downloads the latest version of the Rich Header compiler information from https://github.com/dishather/richprint/blob/master/comp_id.txt when building the docker container.

It also incorporate the ordlookup files from https://github.com/erocarrera/pefile/tree/master/ordlookup
And the statically built c release of https://github.com/NextronSystems/gimphash
Those last two are statically built in the module and may need to be updated once in a while.

## Certificate blocklists

The service flags PE files signed with known-bad certificates (heuristic 29) using two lists:

- MalwareBazaar's [Code Signing Certificate Blocklist (CSCB)](https://bazaar.abuse.ch/api/#cscb)
- [CertGraveyard](https://certgraveyard.org/)'s revoked code signing certificate list

Both lists are kept up to date by the service updater (see `update_config` in `service_manifest.yml`);
snapshots bundled with the service are used until the updater runs. The CertGraveyard snapshot is
refreshed when the docker image is built (falling back to the committed copy if the endpoint is
unreachable), so deployments without internet access still get data as fresh as their build.

Downloading the CSCB list requires a free abuse.ch account. To enable it, create an account at
https://auth.abuse.ch/, generate an Auth-Key, then in the Assemblyline UI set the `Auth-Key` header
of the `cscb` update source (Administration > Services > PE > Updates) to your key, replacing the
`<REPLACE_ME>` placeholder. The CertGraveyard list requires no authentication.

## Image variants and tags

Assemblyline services are built from the [Assemblyline service base image](https://hub.docker.com/r/cccs/assemblyline-v4-service-base),
which is based on Debian 11 with Python 3.11.

Assemblyline services use the following tag definitions:

| **Tag Type** | **Description**                                                                                  |      **Example Tag**       |
| :----------: | :----------------------------------------------------------------------------------------------- | :------------------------: |
|    latest    | The most recent build (can be unstable).                                                         |          `latest`          |
|  build_type  | The type of build used. `dev` is the latest unstable build. `stable` is the latest stable build. |     `stable` or `dev`      |
|    series    | Complete build details, including version and build type: `version.buildType`.                   | `4.5.stable`, `4.5.1.dev3` |

## Running this service

This is an Assemblyline service. It is designed to run as part of the Assemblyline framework.

If you would like to test this service locally, you can run the Docker image directly from the a shell:

    docker run \
        --name PE \
        --env SERVICE_API_HOST=http://`ip addr show docker0 | grep "inet " | awk '{print $2}' | cut -f1 -d"/"`:5003 \
        --network=host \
        cccs/assemblyline-service-pe

To add this service to your Assemblyline deployment, follow this
[guide](https://cybercentrecanada.github.io/assemblyline4_docs/developer_manual/services/run_your_service/#add-the-container-to-your-deployment).

## Documentation

General Assemblyline documentation can be found at: https://cybercentrecanada.github.io/assemblyline4_docs/

# Service PE

Ce service extrait les information (imports, exports, noms de sections, ...) des executables windows en utilisant la librairie LIEF.

Ceci est un remplacement direct pour le service original d'Assemblyline nommé PEFile.

# Dépendances
Ce service utilise la librarie LIEF.
Ce service télécharge aussi la dernière version du `Rich Header compiler information` provenant de https://github.com/dishather/richprint/blob/master/comp_id.txt lorsque l'image docker est construite.

Ce service comprend aussi les fichier composant l'outil ordlookup provenant de https://github.com/erocarrera/pefile/tree/master/ordlookup
Ainsi qu'une version statiquement compilée de https://github.com/NextronSystems/gimphash en C
Ces deux derniers sont statiquement compilés dans le module et devraient être mises à jour périodiquement.

## Listes de blocage de certificats

Le service détecte les fichiers PE signés avec des certificats malveillants connus (heuristique 29) à l'aide de deux listes:

- La [Code Signing Certificate Blocklist (CSCB)](https://bazaar.abuse.ch/api/#cscb) de MalwareBazaar
- La liste de certificats de signature de code révoqués de [CertGraveyard](https://certgraveyard.org/)

Ces deux listes sont maintenues à jour par le service de mise à jour (voir `update_config` dans
`service_manifest.yml`); des copies incluses avec le service sont utilisées jusqu'à sa première exécution.
La copie CertGraveyard est rafraîchie lors de la construction de l'image docker (avec repli sur la copie
du dépôt si le point d'accès est injoignable), de sorte que les déploiements sans accès internet
disposent de données aussi récentes que leur image.

Le téléchargement de la liste CSCB nécessite un compte abuse.ch gratuit. Pour l'activer, créez un compte à
https://auth.abuse.ch/, générez une clé (`Auth-Key`), puis dans l'interface d'Assemblyline, remplacez la
valeur `<REPLACE_ME>` de l'en-tête `Auth-Key` de la source `cscb` (Administration > Services > PE > Mises à jour)
par votre clé. La liste CertGraveyard ne nécessite aucune authentification.

## Variantes et étiquettes d'image

Les services d'Assemblyline sont construits à partir de l'image de base [Assemblyline service](https://hub.docker.com/r/cccs/assemblyline-v4-service-base),
qui est basée sur Debian 11 avec Python 3.11.

Les services d'Assemblyline utilisent les définitions d'étiquettes suivantes:

| **Type d'étiquette** | **Description**                                                                                                |  **Exemple d'étiquette**   |
| :------------------: | :------------------------------------------------------------------------------------------------------------- | :------------------------: |
|   dernière version   | La version la plus récente (peut être instable).                                                               |          `latest`          |
|      build_type      | Type de construction utilisé. `dev` est la dernière version instable. `stable` est la dernière version stable. |     `stable` ou `dev`      |
|        série         | Détails de construction complets, comprenant la version et le type de build: `version.buildType`.              | `4.5.stable`, `4.5.1.dev3` |

## Exécution de ce service

Ce service est spécialement optimisé pour fonctionner dans le cadre d'un déploiement d'Assemblyline.

Si vous souhaitez tester ce service localement, vous pouvez exécuter l'image Docker directement à partir d'un terminal:

    docker run \
        --name PE \
        --env SERVICE_API_HOST=http://`ip addr show docker0 | grep "inet " | awk '{print $2}' | cut -f1 -d"/"`:5003 \
        --network=host \
        cccs/assemblyline-service-pe

Pour ajouter ce service à votre déploiement d'Assemblyline, suivez ceci
[guide](https://cybercentrecanada.github.io/assemblyline4_docs/fr/developer_manual/services/run_your_service/#add-the-container-to-your-deployment).

## Documentation

La documentation générale sur Assemblyline peut être consultée à l'adresse suivante: https://cybercentrecanada.github.io/assemblyline4_docs/
