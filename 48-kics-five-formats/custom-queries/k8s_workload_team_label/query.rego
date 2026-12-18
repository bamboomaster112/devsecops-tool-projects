package Cx

# KBX-K8S-3: a Deployment must have metadata.labels.team.
CxPolicy[result] {
	document := input.document[i]
	document.kind == "Deployment"
	metadata := document.metadata
	not metadata.labels.team

	result := {
		"documentId": document.id,
		"resourceType": document.kind,
		"resourceName": metadata.name,
		"searchKey": sprintf("metadata.name={{%s}}", [metadata.name]),
		"issueType": "MissingAttribute",
		"keyExpectedValue": "metadata.labels.team is set",
		"keyActualValue": "metadata.labels.team is missing",
	}
}
