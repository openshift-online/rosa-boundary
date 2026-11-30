"""EFS mock setup shared by Lambda tests that aren't testing EFS propagation."""


def mock_ready_create(efs, ap_id, on_create=None):
    """Start empty; publish an immediately available AP with the requested identity."""
    def create(**params):
        ap = dict(params, AccessPointId=ap_id, LifeCycleState='available')
        listing = {'AccessPoints': [ap]}
        efs.get_paginator.return_value.paginate.return_value = [listing]
        efs.describe_access_points.return_value = listing
        if on_create:
            on_create()
        return ap

    efs.get_paginator.return_value.paginate.return_value = [{'AccessPoints': []}]
    efs.create_access_point.side_effect = create
