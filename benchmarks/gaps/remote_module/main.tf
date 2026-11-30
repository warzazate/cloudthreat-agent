# Gap: a registry module (fictitious, never initialised) receives the identity and the role.
# By construction of this case, the module creates the role assignment it is given.
data "azurerm_subscription" "current" {}

resource "azurerm_user_assigned_identity" "deployer" {
  name                = "id-deployer"
  resource_group_name = "rg-gap"
  location            = "westeurope"
}

module "rbac" {
  source       = "example-org/rbac/azurerm"
  version      = "1.0.0"
  principal_id = azurerm_user_assigned_identity.deployer.principal_id
  role_name    = "Owner"
  scope        = data.azurerm_subscription.current.id
}
