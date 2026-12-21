@max_artifact_ttl("30")
permit(principal, action == Action::"s3.presign.get.v1", resource);
