var async = require('async');
var helpers = require('../../../helpers/aws');

var statefulResourceTypes = ['AWS::Backup::BackupVault', 'AWS::CloudFormation::Stack', 'AWS::Cognito::UserPool',
    'AWS::DocDB::DBCluster', 'AWS::DocDB::DBInstance', 'AWS::DynamoDB::GlobalTable', 'AWS::DynamoDB::Table',
    'AWS::EC2::Volume', 'AWS::EFS::FileSystem', 'AWS::EMR::Cluster', 'AWS::ElastiCache::CacheCluster',
    'AWS::ElastiCache::ReplicationGroup', 'AWS::Elasticsearch::Domain', 'AWS::FSx::FileSystem', 'AWS::KMS::Key',
    'AWS::Kinesis::Stream', 'AWS::Logs::LogGroup', 'AWS::Neptune::DBCluster', 'AWS::Neptune::DBInstance',
    'AWS::OpenSearchService::Domain', 'AWS::Organizations::Account', 'AWS::QLDB::Ledger', 'AWS::RDS::DBCluster',
    'AWS::RDS::DBInstance', 'AWS::Redshift::Cluster', 'AWS::SDB::Domain', 'AWS::SQS::Queue', 'AWS::SecretsManager::Secret'];

var protectedPolicies = ['Retain', 'RetainExceptOnCreate', 'Snapshot'];

function getUnprotectedResources(template) {
    var resources = template.Resources;
    if (!resources || typeof resources !== 'object') return [];

    return Object.keys(resources).filter(function(logicalId) {
        var resource = resources[logicalId];
        return !!resource && statefulResourceTypes.includes(resource.Type) &&
            !protectedPolicies.includes(resource.DeletionPolicy);
    });
}

module.exports = {
    title: 'CloudFormation Resource Deletion Policy',
    category: 'CloudFormation',
    domain: 'Application Integration',
    severity: 'Medium',
    description: 'Ensures that stateful resources in CloudFormation stacks have a deletion policy that retains their data.',
    more_info: 'By default, AWS CloudFormation deletes a resource and all its data when its stack is deleted. Setting DeletionPolicy to Retain, RetainExceptOnCreate or Snapshot on stateful resources such as databases, volumes and keys keeps their data.',
    link: 'https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/aws-attribute-deletionpolicy.html',
    recommended_action: 'Set DeletionPolicy to Retain, RetainExceptOnCreate or Snapshot on the listed resources in the CloudFormation stack template.',
    apis: ['CloudFormation:listStacks', 'CloudFormation:getTemplate'],
    realtime_triggers: ['cloudformation:CreateStack','cloudformation:UpdateStack','cloudformation:DeleteStack'],

    run: function(cache, settings, callback) {
        var results = [];
        var source = {};
        var regions = helpers.regions(settings);

        async.each(regions.cloudformation, function(region, rcb){
            var listStacks = helpers.addSource(cache, source,
                ['cloudformation', 'listStacks', region]);

            if (!listStacks) return rcb();

            if (listStacks.err || !listStacks.data) {
                helpers.addResult(results, 3, `Unable to query for CloudFormation stacks: ${helpers.addError(listStacks)}`, region);
                return rcb();
            }

            if (!listStacks.data.length) {
                helpers.addResult(results, 0, 'No CloudFormation stacks found', region);
                return rcb();
            }

            for (var stack of listStacks.data) {
                if (!stack.StackId || !stack.StackName) continue;

                var resource = stack.StackId;
                var template = helpers.addSource(cache, source,
                    ['cloudformation', 'getTemplate', region, stack.StackName]);

                if (!template || template.err || !template.data) {
                    helpers.addResult(results, 3, `Unable to query CloudFormation stack template: ${helpers.addError(template)}`, region, resource);
                    continue;
                }

                if (template.data.TemplateBody) {
                    var parsedTemplate = helpers.parseCloudFormationTemplate(template.data.TemplateBody);

                    if (!parsedTemplate || typeof parsedTemplate !== 'object') {
                        helpers.addResult(results, 3, 'Unable to parse CloudFormation stack template', region, resource);
                        continue;
                    }

                    var unprotectedResources = getUnprotectedResources(parsedTemplate);

                    if (unprotectedResources.length) {
                        helpers.addResult(results, 2,
                            `CloudFormation stack resources do not have a protective deletion policy: ${unprotectedResources.join(', ')}`,
                            region, resource);
                    } else {
                        helpers.addResult(results, 0,
                            'All stateful resources in CloudFormation stack have a protective deletion policy',
                            region, resource);
                    }
                }
            }

            rcb();
        }, function(){
            callback(null, results, source);
        });
    }
};
