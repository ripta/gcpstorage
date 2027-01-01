gcpstorage - A collection of auxiliary GCP storage libraries

multisign
    Generate presigned GCP storage URLs regardless of token source.

    Supported credentials:
      - service account keys, which sign locally
      - the metadata server, such as on GCE, GKE, or Cloud Run
      - impersonated service accounts
      - external accounts that impersonate a service account

    All but the keys sign through the IAM Credentials API. Enable that API, and
    grant the service account roles/iam.serviceAccountTokenCreator on itself.
    Request credentials with the cloud-platform scope.

Run `make` to list the development commands.
