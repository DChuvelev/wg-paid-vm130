"""Offline candidate: fixed safe source-identity categories, no raw error text."""
import re
import sys

VMS=(100,101,103,121,130)
PHASES=('INITIAL','BEFORE_STREAM','AFTER_STREAM','BEFORE_PUBLISH')
CATEGORIES=('SOURCE_IDENTITY_CHANGED','SOURCE_IDENTITY_READ_FAILED','SOURCE_IDENTITY_INVALID')
SAFE_IDENTITY=re.compile(rb'DR2B_VM(?:100|101|103|121|130)_IDENTITY_STOP=(?:INITIAL|BEFORE_STREAM|AFTER_STREAM|BEFORE_PUBLISH):(?:SOURCE_IDENTITY_CHANGED|SOURCE_IDENTITY_READ_FAILED|SOURCE_IDENTITY_INVALID)')

class IdentityStop(RuntimeError): pass


def checked_identity(vm,phase,read,parse,expected=None,emit=None):
    if vm not in VMS or phase not in PHASES:
        raise IdentityStop('identity arguments')
    if emit is None:
        emit=lambda line: print(line,file=sys.stderr,flush=True)
    def stop(category):
        emit(f'DR2B_VM{vm}_IDENTITY_STOP={phase}:{category}')
        raise IdentityStop(category) from None
    try: raw=read(vm,'identity')
    except Exception: stop('SOURCE_IDENTITY_READ_FAILED')
    try:
        value=parse(vm,raw)
        if not (type(value) is dict and set(value)=={'commit','tree'} and all(isinstance(x,str) and re.fullmatch('[a-f0-9]{40}',x) for x in value.values())):
            raise ValueError('identity schema')
    except Exception: stop('SOURCE_IDENTITY_INVALID')
    if expected is not None and value!=expected: stop('SOURCE_IDENTITY_CHANGED')
    return value
