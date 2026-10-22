export class HttpError extends Error {
  constructor(status,message){super(message);this.status=status;}
}
export const badRequest=message=>new HttpError(400,message);
