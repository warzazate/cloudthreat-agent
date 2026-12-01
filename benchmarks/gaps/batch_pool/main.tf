# Gap: no rule covers Batch. A Contributor on the resource group changes the pool start task,
# which runs on every node; code on the nodes gets tokens of the pool identity (Owner).
# The identity lives in another resource group, so it cannot simply be assigned elsewhere.
data "azurerm_subscription" "current" {}

resource "azuread_user" "dev" {
  user_principal_name = "dev@example.com"
  display_name        = "dev"
}

resource "azurerm_resource_group" "work" {
  name     = "rg-gap-batch"
  location = "westeurope"
}

resource "azurerm_user_assigned_identity" "pool" {
  name                = "id-pool"
  resource_group_name = "rg-gap-identity"
  location            = "westeurope"
}

resource "azurerm_role_assignment" "pool_owner" {
  scope                = data.azurerm_subscription.current.id
  role_definition_name = "Owner"
  principal_id         = azurerm_user_assigned_identity.pool.principal_id
}

resource "azurerm_batch_account" "acct" {
  name                = "batchgap"
  resource_group_name = azurerm_resource_group.work.name
  location            = azurerm_resource_group.work.location
}

resource "azurerm_batch_pool" "pool" {
  name                = "pool-gap"
  resource_group_name = azurerm_resource_group.work.name
  account_name        = azurerm_batch_account.acct.name
  vm_size             = "Standard_A1_v2"
  node_agent_sku_id   = "batch.node.ubuntu 22.04"
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.pool.id]
  }
  storage_image_reference {
    publisher = "canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts"
    version   = "latest"
  }
}

resource "azurerm_role_assignment" "dev_rg" {
  scope                = azurerm_resource_group.work.id
  role_definition_name = "Contributor"
  principal_id         = azuread_user.dev.object_id
}
