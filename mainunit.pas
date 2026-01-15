unit mainunit;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, Forms, Controls, Graphics, Dialogs, StdCtrls,
  ipcezcrypt, ipctypes;

type

  { TMainForm }

  TMainForm = class(TForm)
    e_user0pw: TEdit;
    e_user1pw: TEdit;
    e_dbconfig: TEdit;
    Label1: TLabel;
    l_user0: TLabel;
    l_user1: TLabel;
    procedure e_dbconfigChange(Sender: TObject);
    procedure grabPw;
  private

  public

  end;

var
  MainForm: TMainForm;

implementation

{$R *.lfm}

function HexToByte(aHEXValue: string): Byte;
begin
  Result := 0;

  aHEXValue := Trim(aHEXValue);
  if Length(aHEXValue) > 2 then
    aHEXValue := Copy(aHEXValue, 1, 2);

  case Length(aHEXValue) of
    1:
      begin
        case aHEXValue[1] of
          '0'..'9':
            Result := StrToInt(aHEXValue[1]);
          'A':
            Result := 10;
          'B':
            Result := 11;
          'C':
            Result := 12;
          'D':
            Result := 13;
          'E':
            Result := 14;
          'F':
            Result := 15;
        end;
      end;
    2:
      begin
        case aHEXValue[1] of
          '0'..'9':
            Result := StrToInt(aHEXValue[1]) * 16;
          'A':
            Result := 160;
          'B':
            Result := 176;
          'C':
            Result := 192;
          'D':
            Result := 208;
          'E':
            Result := 224;
          'F':
            Result := 240;
        end;

        case aHEXValue[2] of
          '0'..'9':
            Result := Result + StrToInt(aHEXValue[2]);
          'A':
            Result := Result + 10;
          'B':
            Result := Result + 11;
          'C':
            Result := Result + 12;
          'D':
            Result := Result + 13;
          'E':
            Result := Result + 14;
          'F':
            Result := Result + 15;
        end;
      end;
  end;
end;




procedure GetFBDBLogin(const aUserType: Integer; aConfig: string; var aUser, aPassword: string);
Const
  lcHilfStr = 'BESONDERE AUSWAHL ODER CONFIGURATION';
  lcHilfStr2 = '!Ab_If&12(01)kW';
var
  lEzCrypt: TipcEzCrypt;
  lByte: Byte;
  I: Integer;
  lLen: Integer;
  lAddStr: string;
  lTmpTxt: string;
  lAddLen: Integer;
  lStartInt: Integer;
begin
  aUser := '';
  aPassword := '';

  lEzCrypt := TipcEzCrypt.Create(Nil);
  try
    lEzCrypt.Algorithm := ezAES;
    lEzCrypt.UseHex := True;

    case aUserType of
      0: aUser := lcHilfStr[24] + lcHilfStr[2] + lcHilfStr[26] +
                    lcHilfStr[11] + lcHilfStr[6] + lcHilfStr[24] + lcHilfStr[4];
      else
        aUser := lcHilfStr[3] + 'Y' + lcHilfStr[13] + lcHilfStr[6] +
                   lcHilfStr[1] + lcHilfStr[32];
    end;
    lEzCrypt.InputMessage := 'BELA!' + aUser + '_2022_Edv';
    lEzCrypt.KeyPassword := aConfig;
    lEzCrypt.Encrypt();
    lTmpTxt := lEzCrypt.OutputMessage;

    for I := 1 to (Length(lTmpTxt) Div 2) do
    begin
      lByte := HexToByte(Copy(lTmpTxt, (I - 1) + 1, 2));
      if ((lByte >= 33) and (lByte <= 125) and (Length(aPassword) < 20)) then
        aPassword := aPassword + Char(lByte);
    end;

    lLen := Length(aPassword);
    if lLen < 20 then
    begin
      lAddStr := Copy(lcHilfStr2, 1, 20 - lLen);
      lAddLen := Length(lAddStr);
      if lAddLen > 1 then
      begin
        lStartInt := lAddLen Div 2;
        aPassword := Copy(lAddStr, lStartInt + 1, lAddLen - lStartInt) +
                       aPassword + Copy(lAddStr, 1, lStartInt);
      end else
        aPassword := aPassword + lAddStr;
    end;
  finally
    lEzCrypt.Free;
  end;
end;

{ TMainForm }

procedure TMainForm.grabPw;
var
  dbConfig, dbUser, dbPassword : string;
begin
  dbConfig := e_dbconfig.Text;
  dbPassword := '';
  dbUser := '';
  try
    GetFBDBLogin(0,dbConfig,dbUser,dbPassword);
    l_user0.Caption := dbUser;
    e_user0pw.Text:= dbPassword;

    GetFBDBLogin(1,dbConfig,dbUser,dbPassword);
    l_user1.Caption := dbUser;
    e_user1pw.Text:= dbPassword;

    e_user0pw.Color := clLime;
    e_user1pw.Color := clLime;
  except
    on E: Exception do
    begin
      showMessage('Error occured: '+#13#10+ E.Message);
      e_user0pw.Color := clDefault;
      e_user1pw.Color := clDefault;
    end;
  end;
end;

procedure TMainForm.e_dbconfigChange(Sender: TObject);
begin
  grabPw;
end;

end.

