from connectors.core.connector import Connector, ConnectorError, get_logger

from .operations import OPERATIONS, check_health

logger = get_logger('crowdstrike-falcon-v2')


class CrowdStrikeFalconV2(Connector):
    def execute(self, config, operation, params, **kwargs):
        action = OPERATIONS.get(operation)
        if action is None:
            raise ConnectorError('Unknown operation: %s' % operation)
        try:
            return action(config, params or {})
        except ConnectorError:
            raise
        except Exception as err:
            logger.exception('%s failed', operation)
            raise ConnectorError('%s failed: %s' % (operation, err))

    def check_health(self, config):
        return check_health(config)
