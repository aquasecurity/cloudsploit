var expect = require('chai').expect;
var cloudformationResourceDeletionPolicy = require('./cloudformationResourceDeletionPolicy');

const stacks = [
    {
        "StackId": "arn:aws:cloudformation:us-east-1:111122223333:stack/AKD/081ed430-3733-11eb-a560-12e26def3eab",
        "StackName": "AKD",
        "StackStatus": "CREATE_COMPLETE"
    }
];

const createCache = (stacks, resources) => {
    return {
        cloudformation: {
            listStacks: {
                'us-east-1': {
                    err: null,
                    data: stacks
                }
            },
            getTemplate: {
                'us-east-1': {
                    'AKD': {
                        err: null,
                        data: resources ? { TemplateBody: JSON.stringify({ Resources: resources }) } : null
                    }
                }
            }
        }
    };
};

const createErrorCache = () => {
    return {
        cloudformation: {
            listStacks: {
                'us-east-1': {
                    err: {
                        message: 'error listing CloudFormation stacks'
                    }
                }
            }
        }
    };
};

const createNullCache = () => {
    return {
        cloudformation: {
            listStacks: {
                'us-east-1': null
            }
        }
    };
};

describe('cloudformationResourceDeletionPolicy', function () {
    describe('run', function () {
        it('should PASS if all stateful resources have a protective deletion policy', function (done) {
            const cache = createCache(stacks, {
                UsersTable: { Type: 'AWS::DynamoDB::Table', DeletionPolicy: 'Retain' }
            });

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(1);
                expect(results[0].status).to.equal(0);
                expect(results[0].region).to.equal('us-east-1');
                done();
            });
        });

        it('should FAIL if any stateful resource does not have a protective deletion policy', function (done) {
            const cache = createCache(stacks, {
                UsersTable: { Type: 'AWS::DynamoDB::Table', DeletionPolicy: 'Retain' },
                JobsQueue: { Type: 'AWS::SQS::Queue' }
            });

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(1);
                expect(results[0].status).to.equal(2);
                expect(results[0].region).to.equal('us-east-1');
                expect(results[0].message).to.include('JobsQueue');
                done();
            });
        });

        it('should PASS if no CloudFormation stacks found', function (done) {
            const cache = createCache([]);

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(1);
                expect(results[0].status).to.equal(0);
                expect(results[0].region).to.equal('us-east-1');
                done();
            });
        });

        it('should UNKNOWN if unable to list stacks', function (done) {
            const cache = createErrorCache();

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(1);
                expect(results[0].status).to.equal(3);
                expect(results[0].region).to.equal('us-east-1');
                done();
            });
        });

        it('should UNKNOWN if unable to get stack template', function (done) {
            const cache = createCache(stacks);

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(1);
                expect(results[0].status).to.equal(3);
                expect(results[0].region).to.equal('us-east-1');
                done();
            });
        });

        it('should not return any results if list stacks response is not found', function (done) {
            const cache = createNullCache();

            cloudformationResourceDeletionPolicy.run(cache, {}, (err, results) => {
                expect(results.length).to.equal(0);
                done();
            });
        });
    });
});
