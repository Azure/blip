"""Shared platform and tenant setup for the local Mortise controller tests."""

from sandboxes import manifests
from tenants import api, default_namespace, registration, request, scope, tenants, trds


def install_fleet(admin, *, pools=True, pool_rbac=False):
    """Install platform resources and return a tenant factory for this fixture."""
    default_namespace(admin)  # Mortise checkpoint streams
    objects = manifests('../../tenon/deploy/keepalive.yaml', '../../mortise/deploy/trd.yaml',
                        '../../mortise/deploy/rbac.yaml', 'trd.yaml')
    if pools:
        # The tests drive pool inventory and claim status by hand. Running the
        # pool controller would race those writes.
        objects += [obj for obj in manifests('vm-pools.yaml') if obj['kind'] == 'TenonResourceDefinition'
                    or (pool_rbac and obj['kind'] != 'Controller')]
    definitions = {}
    for obj in objects + manifests('sandboxes.yaml'):
        if obj['kind'] == 'TenonResourceDefinition':
            definitions[obj['spec']['names']['plural']] = obj
        request(admin, api + obj['kind'].lower() + 's', obj)

    def tenant(name, cell, resources='', *, spec=None, **metadata):
        obj = registration(name, cell=cell, **(spec or {}))
        obj['metadata'].update(metadata)
        uid = request(admin, tenants, obj)['metadata']['uid']
        default_namespace(admin, uid)
        for resource in resources.split():
            request(admin, trds, definitions[resource], h=scope(uid))
        return uid

    return tenant
