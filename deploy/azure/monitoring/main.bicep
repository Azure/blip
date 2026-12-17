param name string
param location string = resourceGroup().location

resource workspace 'Microsoft.Monitor/accounts@2023-04-03' = {
  name: name
  location: location
  properties: {}
}

resource publisher 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${name}-metrics'
  location: location
}

resource grafana 'Microsoft.Dashboard/grafana@2025-08-01' = {
  name: name
  location: location
  identity: { type: 'SystemAssigned' }
  sku: { name: 'Standard' }
  properties: {
    grafanaMajorVersion: '12'
    grafanaIntegrations: {
      azureMonitorWorkspaceIntegrations: [{ azureMonitorWorkspaceResourceId: workspace.id }]
    }
  }
}

output identity string = publisher.id
output workspaceId string = workspace.id
output grafanaId string = grafana.id
